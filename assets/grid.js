(() => {
  'use strict';

  const TILE_ROWS = 200;
  const TILE_COLS = 50;
  const VIEW_ROWS = 40;
  const VIEW_COLS = 16;
  const MAX_CACHED_TILES = 8;
  const MIN_COL_CH = 6;
  const MAX_COL_CH = 40;

  const root = document.getElementById('grid-app');
  if (!root) return;

  const dataUrl = root.dataset.csvUrl;
  if (!dataUrl) return;

  const statusEl = document.getElementById('grid-status');
  const errorEl = document.getElementById('grid-error');
  const errorMsgEl = document.getElementById('grid-error-msg');
  const retryBtn = document.getElementById('grid-retry');
  const viewport = document.getElementById('grid-viewport');
  const thead = document.getElementById('grid-head');
  const tbody = document.getElementById('grid-body');
  const jumpForm = document.getElementById('grid-jump-form');
  const jumpRowInput = document.getElementById('grid-jump-row');
  const jumpColInput = document.getElementById('grid-jump-col');
  const prevRowsBtn = document.getElementById('grid-prev-rows');
  const nextRowsBtn = document.getElementById('grid-next-rows');
  const prevColsBtn = document.getElementById('grid-prev-cols');
  const nextColsBtn = document.getElementById('grid-next-cols');
  const detailBox = document.getElementById('grid-cell-detail');
  const detailLabel = document.getElementById('grid-cell-detail-label');
  const detailValue = document.getElementById('grid-cell-detail-value');

  const tileCache = new Map();
  let viewRow = 0;
  let viewCol = 0;
  let renderedRowEnd = 0;
  let renderedColEnd = 0;
  let totalRows = null;
  let totalCols = null;
  let lastRequestId = 0;
  let lastCellRequestId = 0;

  function clearEl(el) {
    while (el.firstChild) {
      el.removeChild(el.firstChild);
    }
  }

  function showError(message, canRetry) {
    errorMsgEl.textContent = message;
    retryBtn.hidden = !canRetry;
    errorEl.hidden = false;
  }

  function hideError() {
    errorEl.hidden = true;
    errorMsgEl.textContent = '';
    retryBtn.hidden = true;
  }

  function setStatus(text) {
    statusEl.textContent = text;
  }

  function cacheGet(key) {
    const val = tileCache.get(key);
    if (!val) return null;
    tileCache.delete(key);
    tileCache.set(key, val);
    return val;
  }

  function cacheSet(key, val) {
    if (tileCache.has(key)) {
      tileCache.delete(key);
    }
    while (tileCache.size >= MAX_CACHED_TILES) {
      const oldest = tileCache.keys().next().value;
      tileCache.delete(oldest);
    }
    tileCache.set(key, val);
  }

  async function fetchTile(rb, cb) {
    const key = `${rb}:${cb}`;
    const cached = cacheGet(key);
    if (cached) return cached;

    const url = `${dataUrl}?rb=${rb}&cb=${cb}`;
    const res = await fetch(url, {
      credentials: 'omit',
      headers: { Accept: 'application/json' },
    });

    if (!res.ok) {
      let msg = `Error loading CSV tile (HTTP ${res.status}).`;
      let canRetry = res.status === 503 || res.status >= 500;
      try {
        const body = await res.json();
        if (body && typeof body.error === 'string') {
          msg = `${body.error} (HTTP ${res.status})`;
        }
      } catch {
        // Keep generic HTTP error message.
      }
      if (res.status === 503) {
        const retryAfter = res.headers.get('retry-after');
        if (retryAfter) {
          msg += ` Retry after ${retryAfter}s.`;
        }
      }
      if (res.status === 422 || res.status === 404 || res.status === 451 || res.status === 400) {
        canRetry = false;
      }
      const err = new Error(msg);
      err.canRetry = canRetry;
      throw err;
    }

    const tile = await res.json();
    cacheSet(key, tile);
    return tile;
  }

  async function inspectCell(r, c) {
    const reqId = ++lastCellRequestId;
    detailLabel.textContent = `Row ${r}, Col ${c}`;
    detailValue.textContent = 'Loading…';
    detailBox.hidden = false;

    try {
      const res = await fetch(`${dataUrl}?r=${r}&c=${c}`, {
        credentials: 'omit',
        headers: { Accept: 'application/json' },
      });
      if (reqId !== lastCellRequestId) return;
      if (!res.ok) {
        detailValue.textContent = `Failed to load cell (HTTP ${res.status}).`;
        return;
      }
      const body = await res.json();
      if (reqId !== lastCellRequestId) return;
      detailValue.textContent = body.value === null ? '(empty)' : String(body.value);
    } catch {
      if (reqId !== lastCellRequestId) return;
      detailValue.textContent = 'Network error loading cell.';
    }
  }

  function computeColWidths(rowsSlice, colStart, colCount) {
    const widths = new Array(colCount);
    for (let c = 0; c < colCount; c += 1) {
      let maxLen = String(colStart + c).length + 2;
      for (let r = 0; r < rowsSlice.length; r += 1) {
        const row = rowsSlice[r];
        if (!row) continue;
        const val = c < row.length ? String(row[c]) : '';
        const firstLine = val.indexOf('\n') === -1 ? val : val.slice(0, val.indexOf('\n'));
        if (firstLine.length > maxLen) {
          maxLen = firstLine.length;
        }
      }
      widths[c] = Math.max(MIN_COL_CH, Math.min(MAX_COL_CH, maxLen + 2));
    }
    return widths;
  }

  function updateNavButtons() {
    prevRowsBtn.disabled = viewRow <= 0;
    prevColsBtn.disabled = viewCol <= 0;
    nextRowsBtn.disabled = totalRows !== null && renderedRowEnd >= totalRows;
    nextColsBtn.disabled = totalCols !== null && renderedColEnd >= totalCols;
  }

  function renderSlice(tile, startRow, startCol) {
    const tileRows = Array.isArray(tile.rows) ? tile.rows : [];
    const rowBase = Number(tile.row_offset) || 0;
    const colBase = Number(tile.col_offset) || 0;
    totalRows = Number(tile.total_rows) || 0;
    totalCols = Number(tile.total_cols) || 0;

    const localRowStart = Math.max(0, startRow - rowBase);
    const localColStart = Math.max(0, startCol - colBase);
    const rowEnd = Math.min(totalRows, startRow + VIEW_ROWS, rowBase + tileRows.length);
    const colEnd = Math.min(totalCols, startCol + VIEW_COLS, colBase + TILE_COLS);
    renderedRowEnd = rowEnd;
    renderedColEnd = colEnd;
    const rowCount = Math.max(0, rowEnd - startRow);
    const colCount = Math.max(0, colEnd - startCol);

    const rowsSlice = [];
    for (let i = 0; i < rowCount; i += 1) {
      const srcRow = tileRows[localRowStart + i];
      if (!Array.isArray(srcRow)) {
        rowsSlice.push([]);
      } else {
        rowsSlice.push(srcRow.slice(localColStart, localColStart + colCount));
      }
    }

    const widths = computeColWidths(rowsSlice, startCol, colCount);

    clearEl(thead);
    clearEl(tbody);

    const headRow = document.createElement('tr');
    const corner = document.createElement('th');
    corner.className = 'grid-corner';
    corner.scope = 'col';
    corner.textContent = 'r \\ c';
    headRow.appendChild(corner);

    for (let c = 0; c < colCount; c += 1) {
      const th = document.createElement('th');
      th.scope = 'col';
      th.textContent = String(startCol + c);
      th.style.width = `${widths[c]}ch`;
      th.style.minWidth = `${widths[c]}ch`;
      headRow.appendChild(th);
    }
    thead.appendChild(headRow);

    for (let r = 0; r < rowCount; r += 1) {
      const tr = document.createElement('tr');
      const rowNum = startRow + r;
      const rh = document.createElement('th');
      rh.scope = 'row';
      rh.textContent = String(rowNum);
      tr.appendChild(rh);

      const cells = rowsSlice[r];
      for (let c = 0; c < colCount; c += 1) {
        const td = document.createElement('td');
        const colNum = startCol + c;
        const val = c < cells.length ? String(cells[c]) : '';
        td.textContent = val;
        td.tabIndex = 0;
        td.dataset.row = String(rowNum);
        td.dataset.col = String(colNum);
        td.addEventListener('click', () => {
          inspectCell(rowNum, colNum);
        });
        td.addEventListener('keydown', (ev) => {
          if (ev.key === 'Enter' || ev.key === ' ') {
            ev.preventDefault();
            inspectCell(rowNum, colNum);
          }
        });
        tr.appendChild(td);
      }
      tbody.appendChild(tr);
    }

    jumpRowInput.value = String(startRow);
    jumpColInput.value = String(startCol);

    if (totalRows === 0 || rowCount === 0) {
      setStatus(`No rows in range (total ${totalRows} rows × ${totalCols} cols).`);
    } else {
      setStatus(
        `Rows ${startRow}–${rowEnd - 1} of ${totalRows} · Cols ${startCol}–${colEnd - 1} of ${totalCols}`,
      );
    }
    updateNavButtons();
  }

  async function goTo(targetRow, targetCol) {
    const reqId = ++lastRequestId;
    let r = Math.max(0, Math.floor(targetRow));
    let c = Math.max(0, Math.floor(targetCol));
    if (totalRows !== null && totalRows > 0) {
      r = Math.min(r, totalRows - 1);
    }
    if (totalCols !== null && totalCols > 0) {
      c = Math.min(c, totalCols - 1);
    }
    viewRow = r;
    viewCol = c;
    hideError();
    setStatus('Loading…');

    const rb = Math.floor(r / TILE_ROWS);
    const cb = Math.floor(c / TILE_COLS);
    try {
      const tile = await fetchTile(rb, cb);
      if (reqId !== lastRequestId) return;
      renderSlice(tile, viewRow, viewCol);
    } catch (err) {
      if (reqId !== lastRequestId) return;
      setStatus('Unable to load CSV data.');
      showError(err instanceof Error ? err.message : 'Unknown error.', Boolean(err && err.canRetry));
    }
  }

  jumpForm.addEventListener('submit', (ev) => {
    ev.preventDefault();
    const r = Number.parseInt(jumpRowInput.value, 10);
    const c = Number.parseInt(jumpColInput.value, 10);
    if (!Number.isFinite(r) || r < 0 || !Number.isFinite(c) || c < 0) {
      showError('Enter non-negative integer row and column coordinates.', false);
      return;
    }
    goTo(r, c);
  });

  prevRowsBtn.addEventListener('click', () => goTo(viewRow - VIEW_ROWS, viewCol));
  nextRowsBtn.addEventListener('click', () => goTo(renderedRowEnd, viewCol));
  prevColsBtn.addEventListener('click', () => goTo(viewRow, viewCol - VIEW_COLS));
  nextColsBtn.addEventListener('click', () => goTo(viewRow, renderedColEnd));
  retryBtn.addEventListener('click', () => goTo(viewRow, viewCol));

  viewport.addEventListener('keydown', (ev) => {
    if (ev.target !== viewport) return;
    if (ev.key === 'PageDown') {
      ev.preventDefault();
      goTo(renderedRowEnd, viewCol);
    } else if (ev.key === 'PageUp') {
      ev.preventDefault();
      goTo(viewRow - VIEW_ROWS, viewCol);
    } else if (ev.key === 'Home') {
      ev.preventDefault();
      goTo(0, 0);
    }
  });

  goTo(0, 0);
})();
