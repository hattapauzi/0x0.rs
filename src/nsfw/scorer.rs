//! The scorer service: a model, a Unix socket and nothing else. The only user of `ort`.

use std::{
    env, fs, io,
    os::unix::fs::{FileTypeExt, PermissionsExt},
    path::Path,
    sync::Arc,
    time::Duration,
};

use ort::{
    session::Session,
    value::{TensorElementType, TensorRef, ValueType},
};
use sha2::{Digest, Sha256};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
    signal::unix::{SignalKind, signal},
    sync::{Mutex, Semaphore},
    time::timeout,
};

use super::{
    FRAME_BYTES, FRAME_SIDE, MAX_FRAMES, OP_MODEL, OP_SCORE, REPLY_MAGIC, REQUEST_MAGIC, VERSION,
    valid,
};

const IO_DEADLINE: Duration = Duration::from_secs(10);
/// Connections served at once; each holds at most one frame. More than one server can open:
/// its uploads (16 at most) and the job.
const MAX_CONNECTIONS: usize = 64;

/// Load the model, then serve `socket` until SIGINT or SIGTERM.
pub async fn run(socket: &Path, model: &Path, threads: u16) -> Result<(), String> {
    let secret = env::vars_os().any(|(name, _)| {
        let name = name.as_encoded_bytes();
        name.starts_with(b"DATABASE_URL") || name.starts_with(b"STORAGE_")
    });
    if secret {
        return Err(
            "nsfw-scorer: unset DATABASE_URL* and STORAGE_*; the scorer must not hold them"
                .to_owned(),
        );
    }
    let watch = |kind| signal(kind).map_err(|_| "nsfw-scorer: cannot watch signals".to_owned());
    let mut interrupt = watch(SignalKind::interrupt())?;
    let mut terminate = watch(SignalKind::terminate())?;

    // A socket left by an earlier run must not look ready while the model loads.
    match fs::symlink_metadata(socket) {
        Ok(found) if found.file_type().is_socket() => fs::remove_file(socket)
            .map_err(|_| "nsfw-scorer: cannot remove the old socket".to_owned())?,
        Ok(_) => return Err("nsfw-scorer: socket path exists and is not a socket".to_owned()),
        Err(_) => {}
    }
    let (infer, digest) = load(model, threads)?;

    let listener =
        UnixListener::bind(socket).map_err(|_| "nsfw-scorer: cannot bind the socket".to_owned())?;
    fs::set_permissions(socket, fs::Permissions::from_mode(0o600))
        .map_err(|_| "nsfw-scorer: cannot set the socket permissions".to_owned())?;
    let stop = async move {
        tokio::select! {
            _ = interrupt.recv() => {}
            _ = terminate.recv() => {}
        }
    };
    serve(listener, digest, infer, stop).await;
    let _ = fs::remove_file(socket);
    Ok(())
}

type Infer = Box<dyn FnMut(&[u8]) -> Option<f32> + Send>;

fn load(model: &Path, threads: u16) -> Result<(Infer, [u8; 32]), String> {
    let library = env::var_os("ORT_DYLIB_PATH")
        .filter(|path| !path.is_empty())
        .ok_or("nsfw-scorer: ORT_DYLIB_PATH is not set")?;
    // Loaded here: `ort` panics if it has to find the library by itself.
    let environment = ort::init_from(library)
        .map_err(|_| "nsfw-scorer: cannot load ONNX Runtime from ORT_DYLIB_PATH")?
        .with_telemetry(false)
        // Its messages name nodes and paths. With a logger set, ORT_LOG has no say.
        .with_logger(Arc::new(|_, _, _, _, _| {}))
        .build()
        .map_err(|_| "nsfw-scorer: cannot start ONNX Runtime")?;

    // Hash the very bytes that are loaded.
    let bytes = fs::read(model).map_err(|_| "nsfw-scorer: cannot read the model file")?;
    let digest = Sha256::digest(&bytes).into();
    let unusable = |_| "nsfw-scorer: cannot load the model".to_owned();
    let mut session = Session::builder(&environment)
        .map_err(unusable)?
        .with_intra_threads(threads.into())
        .map_err(|_| "nsfw-scorer: cannot set the thread count")?
        .with_inter_threads(1)
        .map_err(|_| "nsfw-scorer: cannot set the thread count")?
        .commit_from_memory(&bytes)
        .map_err(unusable)?;
    drop(bytes);

    let side = FRAME_SIDE as i64;
    let input = matches!(session.inputs(), [only] if only.name() == "pixel_values"
        && fits(only.dtype(), &[1, 3, side, side]));
    let output = matches!(session.outputs(), [only] if only.name() == "logits"
        && fits(only.dtype(), &[1, 2]));
    if !input || !output {
        return Err(
            "nsfw-scorer: the model must map pixel_values [N, 3, 384, 384] to logits [N, 2]"
                .to_owned(),
        );
    }
    let mut infer: Infer = Box::new(move |rgb| score(&mut session, rgb));
    if !infer(&[0; FRAME_BYTES]).is_some_and(valid) {
        return Err("nsfw-scorer: the model failed its first run".to_owned());
    }
    Ok((infer, digest))
}

/// A float tensor of this shape, where the model may leave any dimension open.
fn fits(dtype: &ValueType, expected: &[i64]) -> bool {
    matches!(dtype, ValueType::Tensor { ty: TensorElementType::Float32, shape, .. }
        if shape.len() == expected.len()
            && shape.iter().zip(expected).all(|(&found, &want)| found == -1 || found == want))
}

fn score(session: &mut Session, rgb: &[u8]) -> Option<f32> {
    let pixels = FRAME_SIDE * FRAME_SIDE;
    let mut planes = vec![0f32; FRAME_BYTES];
    for (index, pixel) in rgb.chunks_exact(3).enumerate() {
        for (channel, &value) in pixel.iter().enumerate() {
            planes[channel * pixels + index] = (f32::from(value) / 255.0 - 0.5) / 0.5;
        }
    }
    let shape = [1, 3, FRAME_SIDE, FRAME_SIDE];
    let input = TensorRef::from_array_view((shape, planes.as_slice())).ok()?;
    let outputs = session.run(ort::inputs!["pixel_values" => input]).ok()?;
    let (_, logits) = outputs.get("logits")?.try_extract_tensor::<f32>().ok()?;
    match *logits {
        // The softmax of the second class.
        [safe, nsfw] if safe.is_finite() && nsfw.is_finite() => {
            Some(1.0 / (1.0 + (safe - nsfw).exp()))
        }
        _ => None,
    }
}

/// Answer on `listener` until `stop`, running `infer` on one frame at a time.
#[doc(hidden)]
pub async fn serve<F>(
    listener: UnixListener,
    model: [u8; 32],
    infer: F,
    stop: impl Future<Output = ()>,
) where
    F: FnMut(&[u8]) -> Option<f32> + Send + 'static,
{
    let infer = Arc::new(Mutex::new(infer));
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    tokio::pin!(stop);
    loop {
        let accept = async {
            let slot = Arc::clone(&slots).acquire_owned().await;
            (listener.accept().await, slot)
        };
        tokio::select! {
            _ = &mut stop => break,
            (accepted, slot) = accept => {
                let Ok((stream, _)) = accepted else {
                    // Out of descriptors, for one: do not spin.
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                };
                let infer = Arc::clone(&infer);
                tokio::spawn(async move {
                    let _slot = slot;
                    // A refused request is answered by hanging up.
                    let _ = answer(stream, model, infer).await;
                });
            }
        }
    }
}

async fn answer<F>(mut stream: UnixStream, model: [u8; 32], infer: Arc<Mutex<F>>) -> io::Result<()>
where
    F: FnMut(&[u8]) -> Option<f32> + Send + 'static,
{
    let refused = || io::Error::from(io::ErrorKind::InvalidData);
    let mut header = [0u8; 10];
    timeout(IO_DEADLINE, stream.read_exact(&mut header)).await??;
    if &header[..4] != REQUEST_MAGIC || header[4] != VERSION {
        return Err(refused());
    }
    let count = u32::from_be_bytes([header[6], header[7], header[8], header[9]]) as usize;
    let mut reply = REPLY_MAGIC.to_vec();
    reply.push(VERSION);
    match header[5] {
        OP_MODEL if count == 0 => reply.extend_from_slice(&model),
        OP_SCORE if (1..=MAX_FRAMES).contains(&count) => {
            for _ in 0..count {
                let mut frame = vec![0; FRAME_BYTES];
                timeout(IO_DEADLINE, stream.read_exact(&mut frame)).await??;
                let mut infer = Arc::clone(&infer).lock_owned().await;
                let score = tokio::task::spawn_blocking(move || infer(&frame))
                    .await?
                    .filter(|score| valid(*score))
                    .ok_or_else(refused)?;
                reply.extend_from_slice(&score.to_be_bytes());
            }
        }
        _ => return Err(refused()),
    }
    if timeout(IO_DEADLINE, stream.read(&mut [0])).await?? != 0 {
        return Err(refused());
    }
    timeout(IO_DEADLINE, stream.write_all(&reply)).await?
}
