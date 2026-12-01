(function () {
'use strict';

/**
 * Find all unenhanced tables with data-lm-sortfilter and enhance each one.
 */
function enhanceAll() {
  var tables = document.querySelectorAll('table[data-lm-sortfilter]:not([data-lm-sf-done])');
  for (var i = 0; i < tables.length; i++) {
    enhance(tables[i]);
  }
}

/**
 * Enhance a single table: add filter row, click-to-sort headers, and sort indicators.
 */
function enhance(table) {
  if (table.hasAttribute('data-lm-sf-done')) return;
  table.setAttribute('data-lm-sf-done', '1');

  var thead = table.querySelector('thead');
  if (!thead) return;
  var headerRow = thead.querySelector('tr:first-child');
  if (!headerRow) return;
  var headerCells = headerRow.querySelectorAll('th');
  if (!headerCells.length) return;

  // Determine which columns are "active" (non-empty header text).
  var activeCols = [];
  for (var i = 0; i < headerCells.length; i++) {
    if (headerCells[i].textContent.trim()) {
      activeCols.push(i);
    }
  }
  if (!activeCols.length) {
    // No active columns — mark done and bail.
    return;
  }

  // Check that most tbody rows have the expected cell count.
  var tbody = table.querySelector('tbody');
  if (tbody) {
    var rows = tbody.querySelectorAll(':scope > tr');
    var mismatchCount = 0;
    for (var i = 0; i < rows.length; i++) {
      var cells = rows[i].querySelectorAll(':scope > td, :scope > th');
      if (cells.length !== headerCells.length) {
        mismatchCount++;
      }
    }
    if (mismatchCount) {
      return; // Grouped, two-line or colspan rows: sorting or hiding one row would split it from its partner.
    }
  }

  // Build the filter row.
  buildFilterRow(headerRow, headerCells, activeCols);

  // Attach click handlers for sorting on active header cells.
  attachSortHandlers(headerRow, headerCells, activeCols, table);
}

/**
 * Build and insert a second <tr> into thead containing filter inputs.
 */
function buildFilterRow(headerRow, headerCells, activeCols) {
  var filterRow = document.createElement('tr');
  for (var i = 0; i < headerCells.length; i++) {
    var cell = document.createElement('th');
    cell.className = 'px-4 pb-2';
    if (activeCols.indexOf(i) !== -1) {
      var input = document.createElement('input');
      input.type = 'search';
      input.className = 'w-full px-2 py-1 text-xs font-normal border border-slate-300 rounded';
      input.placeholder = 'Filter';
      input.setAttribute('aria-label', 'Filter ' + headerCells[i].textContent.trim());
      input.addEventListener('input', onFilterInput);
      cell.appendChild(input);
    }
    filterRow.appendChild(cell);
  }
  headerRow.parentNode.insertBefore(filterRow, headerRow.nextSibling);
}

/**
 * Attach click-to-sort handlers to active header cells.
 */
function attachSortHandlers(headerRow, headerCells, activeCols, table) {
  // One sort state per table, shared by its header cells.
  var state = {col: null, dir: 'asc'};
  activeCols.forEach(function (idx) {
    var hc = headerCells[idx];
    hc.style.cursor = 'pointer';
    hc.title = 'Click to sort';

    var indicator = document.createElement('span');
    indicator.className = 'ml-1 text-slate-400';
    hc.appendChild(indicator);

    // idx is per-call here, so each header sorts its own column.
    hc.addEventListener('click', function () {
      if (state.col === idx) {
        state.dir = state.dir === 'asc' ? 'desc' : 'asc';
      } else {
        state.col = idx;
        state.dir = 'asc';
      }
      updateIndicators(headerCells, activeCols, state.col, state.dir);
      applySort(table, state.col, state.dir, headerCells.length);
    });
  });
}

/**
 * Update sort indicators on all active header cells.
 */
function updateIndicators(headerCells, activeCols, currentCol, currentDir) {
  for (var i = 0; i < activeCols.length; i++) {
    var idx = activeCols[i];
    var hc = headerCells[idx];
    var indicator = hc.querySelector('span.ml-1');
    if (idx === currentCol) {
      indicator.textContent = currentDir === 'asc' ? '▲' : '▼';
    } else {
      indicator.textContent = '';
    }
  }
}

/**
 * Apply sort to the tbody rows for the given column and direction.
 */
function applySort(table, colIdx, dir, headerCellCount) {
  var tbody = table.querySelector('tbody');
  if (!tbody) return;
  var rows = tbody.querySelectorAll(':scope > tr');
  if (!rows.length) return;

  // Separate placeholder/colspan rows from data rows.
  var dataRows = [];
  var placeholderRows = [];
  for (var i = 0; i < rows.length; i++) {
    var cells = rows[i].querySelectorAll(':scope > td, :scope > th');
    var isPlaceholder = false;
    if (cells.length !== headerCellCount) {
      isPlaceholder = true;
    }
    if (isPlaceholder) {
      placeholderRows.push(rows[i]);
    } else {
      dataRows.push(rows[i]);
    }
  }

  // Sort data rows.
  dataRows.sort(function (a, b) {
    return compareRows(a, b, colIdx, dir);
  });

  // Re-append data rows, then placeholder rows.
  var frag = document.createDocumentFragment();
  for (var i = 0; i < dataRows.length; i++) {
    frag.appendChild(dataRows[i]);
  }
  for (var i = 0; i < placeholderRows.length; i++) {
    frag.appendChild(placeholderRows[i]);
  }
  tbody.appendChild(frag);
}

/**
 * Compare two rows by the given column index.
 */
function compareRows(a, b, colIdx, dir) {
  var cellsA = a.querySelectorAll(':scope > td');
  var cellsB = b.querySelectorAll(':scope > td');
  var textA = cellsA[colIdx] ? cellsA[colIdx].textContent.trim() : '';
  var textB = cellsB[colIdx] ? cellsB[colIdx].textContent.trim() : '';

  if (textA === '' && textB === '') return 0;
  if (textA === '') return dir === 'asc' ? 1 : -1;
  if (textB === '') return dir === 'asc' ? -1 : 1;

  var cmp = compareValues(textA, textB);
  return dir === 'asc' ? cmp : -cmp;
}

/**
 * Parse a toLocaleString() date/time into ms, reading day/month/year in the browser's own order
 * (Date.parse would take 30/11/2026 as invalid and 02/03/2026 as US). NaN when it is not a date.
 */
function parseLocaleDate(text) {
  var m = text.match(/^(\d{1,4})[\/.-](\d{1,2})[\/.-](\d{1,4})(?:[^\d]+(\d{1,2})[:.](\d{2})(?:[:.](\d{2}))?\s*([AaPp])?[Mm]?)?$/);
  if (!m) return NaN;
  var order = new Intl.DateTimeFormat().formatToParts(new Date(2001, 10, 25))
    .map(function (p) { return p.type; })
    .filter(function (t) { return t === 'day' || t === 'month' || t === 'year'; });
  var f = {};
  for (var i = 0; i < 3; i++) f[order[i]] = Number(m[i + 1]);
  var h = Number(m[4] || 0);
  if (m[7]) h = (h % 12) + (m[7].toLowerCase() === 'p' ? 12 : 0);
  return new Date(f.year < 100 ? 2000 + f.year : f.year, f.month - 1, f.day, h, Number(m[5] || 0), Number(m[6] || 0)).getTime();
}

/**
 * Compare two non-empty text values: try IPv4, then numeric, then locale.
 */
function compareValues(a, b) {
  var ipv4Re = /^\d{1,3}(\.\d{1,3}){3}(\/\d+)?$/;
  if (ipv4Re.test(a) && ipv4Re.test(b)) {
    var partsA = a.split(/[\/.]/).map(Number);
    var partsB = b.split(/[\/.]/).map(Number);
    for (var i = 0; i < 4; i++) {
      if (partsA[i] !== partsB[i]) return partsA[i] - partsB[i];
    }
    return (partsA[4] || 0) - (partsB[4] || 0);
  }
  // Dates (toLocaleString output): compare parsed time, not the leading number, or two dates in one month tie.
  var tA = parseLocaleDate(a);
  var tB = parseLocaleDate(b);
  if (isFinite(tA) && isFinite(tB)) return tA - tB;
  // Plain numbers only: parseFloat would read "11/30/2026" as 11.
  var numRe = /^-?\d+(\.\d+)?$/;
  if (numRe.test(a) && numRe.test(b)) return parseFloat(a) - parseFloat(b);
  return a.localeCompare(b, undefined, {numeric: true, sensitivity: 'base'});
}

/**
 * Re-apply all active filters to the tbody rows.
 */
function onFilterInput() {
  var table = this.closest('table[data-lm-sortfilter]');
  if (!table) return;
  var tbody = table.querySelector('tbody');
  if (!tbody) return;
  // Filters are keyed by column index (inactive columns have no input), so read each input's own column.
  var filterCells = this.closest('tr').children;
  var filters = [];
  for (var i = 0; i < filterCells.length; i++) {
    var inp = filterCells[i].querySelector('input[type="search"]');
    filters.push(inp ? inp.value.trim().toLowerCase() : '');
  }

  var rows = tbody.querySelectorAll(':scope > tr');
  for (var i = 0; i < rows.length; i++) {
    var cells = rows[i].querySelectorAll(':scope > td');
    var show = true;
    for (var j = 0; j < filters.length && show; j++) {
      if (filters[j]) {
        var cellText = cells[j] ? cells[j].textContent.toLowerCase() : '';
        if (cellText.indexOf(filters[j]) === -1) {
          show = false;
        }
      }
    }
    rows[i].style.display = show ? '' : 'none';
  }
}

/**
 * Debounced MutationObserver callback that re-scans for new tables.
 */
function scheduleEnhanceAll() {
  if (scheduleEnhanceAll._rafId) return;
  scheduleEnhanceAll._rafId = requestAnimationFrame(function () {
    scheduleEnhanceAll._rafId = null;
    enhanceAll();
  });
}

/**
 * Initialize: run enhanceAll immediately or on DOMContentLoaded,
 * plus observe mutations for dynamically added tables.
 */
function init() {
  if (document.readyState !== 'loading') {
    enhanceAll();
  } else {
    document.addEventListener('DOMContentLoaded', enhanceAll);
  }
  var observer = new MutationObserver(scheduleEnhanceAll);
  observer.observe(document.body, {childList: true, subtree: true});
}

init();

})();
