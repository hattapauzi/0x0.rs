(function () {
  "use strict";

  var form = document.getElementById("upload-form");
  var dropZone = document.getElementById("drop-zone");
  var fileInput = document.getElementById("file-input");
  var uploadBtn = document.getElementById("upload-btn");
  var cancelBtn = document.getElementById("cancel-btn");
  var progress = document.getElementById("upload-progress");
  var statusBox = document.getElementById("status");
  var errorBox = document.getElementById("error");
  var resultSection = document.getElementById("result");
  var resultUrl = document.getElementById("result-url");
  var copyBtn = document.getElementById("copy-btn");
  var copyStatus = document.getElementById("copy-status");
  var resultExpiry = document.getElementById("result-expiry");

  if (!form || !fileInput || !uploadBtn || !cancelBtn || !progress || !statusBox || !errorBox) {
    return;
  }

  var activeXhr = null;
  var canceledByUser = false;

  function setStatus(text) {
    statusBox.textContent = text;
  }

  function showError(text) {
    errorBox.textContent = text;
    errorBox.hidden = false;
  }

  function clearError() {
    errorBox.textContent = "";
    errorBox.hidden = true;
  }

  function resetControls() {
    activeXhr = null;
    canceledByUser = false;
    uploadBtn.disabled = false;
    cancelBtn.hidden = true;
    progress.hidden = true;
    progress.value = 0;
    progress.textContent = "0%";
  }

  function formatExpiry(headerValue) {
    if (headerValue === null || headerValue === undefined) {
      return "Retention: permanent (does not expire).";
    }
    var trimmed = headerValue.trim();
    if (trimmed === "") {
      return "Retention: permanent (does not expire).";
    }
    if (!/^\d+$/.test(trimmed)) {
      return "Expires: unavailable";
    }
    var ms = Number(trimmed);
    var date = new Date(ms);
    if (!Number.isSafeInteger(ms) || !Number.isFinite(date.getTime())) {
      return "Expires: unavailable";
    }
    var iso = date.toISOString().replace("T", " ").slice(0, 16);
    return "Expires: " + iso + " UTC";
  }

  function startUpload(file) {
    if (!file) {
      showError("Please select a file before uploading.");
      return;
    }
    if (activeXhr) {
      return;
    }

    clearError();
    if (resultSection) {
      resultSection.hidden = true;
    }
    if (copyStatus) {
      copyStatus.textContent = "";
    }

    var formData = new FormData();
    formData.append("file", file, file.name || "file");

    var xhr = new XMLHttpRequest();
    activeXhr = xhr;
    canceledByUser = false;

    uploadBtn.disabled = true;
    cancelBtn.hidden = false;
    progress.hidden = false;
    progress.value = 0;
    progress.textContent = "0%";
    var lastMilestone = 0;
    setStatus("Uploading… 0%");

    xhr.open("POST", form.getAttribute("action") || "/");
    xhr.setRequestHeader("Accept", "text/plain");

    xhr.upload.addEventListener("progress", function (event) {
      if (event.lengthComputable && event.total > 0) {
        var pct = Math.min(100, Math.round((event.loaded / event.total) * 100));
        progress.value = pct;
        progress.textContent = pct + "%";
        var milestone = Math.floor(pct / 25) * 25;
        if (milestone > lastMilestone) {
          lastMilestone = milestone;
          setStatus("Uploading… " + milestone + "%");
        }
      } else {
        progress.removeAttribute("value");
      }
    });

    xhr.addEventListener("load", function () {
      var status = xhr.status;
      var body = (xhr.responseText || "").trim();
      var expiresHeader = xhr.getResponseHeader("X-Expires");
      resetControls();

      if (status >= 200 && status < 300) {
        var isSafeUrl =
          body.startsWith("http://") || body.startsWith("https://") || body.startsWith("/");
        if (!isSafeUrl) {
          setStatus("");
          showError("Upload returned an unexpected response.");
          return;
        }
        if (resultUrl && resultSection && resultExpiry) {
          resultUrl.value = body;
          resultExpiry.textContent = formatExpiry(expiresHeader);
          resultSection.hidden = false;
        }
        setStatus("Upload complete.");
      } else {
        setStatus("");
        showError(body || "Upload failed (HTTP " + status + ").");
      }
    });

    xhr.addEventListener("error", function () {
      resetControls();
      setStatus("");
      showError("Network error while uploading.");
    });

    xhr.addEventListener("abort", function () {
      var wasCanceled = canceledByUser;
      resetControls();
      clearError();
      setStatus(wasCanceled ? "Upload canceled." : "Upload aborted.");
      uploadBtn.focus();
    });

    xhr.send(formData);
  }

  function assignFileToInput(file) {
    if (typeof DataTransfer === "function") {
      try {
        var dt = new DataTransfer();
        dt.items.add(file);
        fileInput.files = dt.files;
      } catch (_err) {
        // Ignore if browser forbids programmatic assignment.
      }
    }
  }

  form.addEventListener("submit", function (event) {
    if (!fileInput.files || fileInput.files.length === 0) {
      return;
    }
    event.preventDefault();
    startUpload(fileInput.files[0]);
  });

  cancelBtn.addEventListener("click", function () {
    if (!activeXhr) {
      return;
    }
    canceledByUser = true;
    activeXhr.abort();
  });

  if (copyBtn && resultUrl && copyStatus) {
    copyBtn.addEventListener("click", function () {
      var text = resultUrl.value;
      if (!text) {
        return;
      }
      function selectFallback() {
        resultUrl.focus();
        resultUrl.select();
        if (typeof resultUrl.setSelectionRange === "function") {
          resultUrl.setSelectionRange(0, text.length);
        }
        copyStatus.textContent = "Clipboard unavailable. URL selected for manual copy.";
      }

      if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
        navigator.clipboard.writeText(text).then(
          function () {
            copyStatus.textContent = "Copied URL to clipboard.";
          },
          function () {
            selectFallback();
          },
        );
      } else {
        selectFallback();
      }
    });
  }

  if (dropZone) {
    var dragDepth = 0;
    dropZone.addEventListener("dragenter", function (event) {
      event.preventDefault();
      dragDepth += 1;
      dropZone.classList.add("is-dragover");
    });
    dropZone.addEventListener("dragover", function (event) {
      event.preventDefault();
      if (event.dataTransfer) {
        event.dataTransfer.dropEffect = "copy";
      }
    });
    dropZone.addEventListener("dragleave", function () {
      dragDepth = Math.max(0, dragDepth - 1);
      if (dragDepth === 0) {
        dropZone.classList.remove("is-dragover");
      }
    });
    dropZone.addEventListener("drop", function (event) {
      event.preventDefault();
      dragDepth = 0;
      dropZone.classList.remove("is-dragover");
      if (activeXhr) {
        return;
      }
      var files = event.dataTransfer && event.dataTransfer.files;
      if (files && files.length > 0) {
        assignFileToInput(files[0]);
        startUpload(files[0]);
      }
    });
  }

  window.addEventListener("dragover", function (event) {
    event.preventDefault();
  });
  window.addEventListener("drop", function (event) {
    event.preventDefault();
  });

  document.addEventListener("paste", function (event) {
    var clipboardData = event.clipboardData;
    if (!clipboardData) {
      return;
    }
    var files = clipboardData.files;
    if (files && files.length > 0) {
      event.preventDefault();
      if (activeXhr) {
        return;
      }
      assignFileToInput(files[0]);
      startUpload(files[0]);
    }
  });
})();
