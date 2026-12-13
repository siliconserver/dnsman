// DNSman: small progressive enhancements, no framework.
(function () {
  // "Add row" for the multi-entry forms in the DNS tab
  document.querySelectorAll('[data-add-row]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      var body = document.getElementById(btn.dataset.addRow);
      var first = body.querySelector('.entry-row');
      var row = first.cloneNode(true);
      row.querySelectorAll('input').forEach(function (i) { i.value = ''; });
      body.appendChild(row);
      row.querySelector('input').focus();
    });
  });
  document.addEventListener('click', function (e) {
    var rm = e.target.closest('[data-remove-row]');
    if (!rm) return;
    var body = rm.closest('tbody');
    if (body.querySelectorAll('.entry-row').length > 1) rm.closest('.entry-row').remove();
    else rm.closest('.entry-row').querySelectorAll('input').forEach(function (i) { i.value = ''; });
  });

  // Inline edit in DNS tables
  document.querySelectorAll('[data-edit]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      var row = btn.closest('tr');
      row.hidden = true;
      var form = document.getElementById(btn.dataset.edit);
      form.hidden = false;
      form.querySelector('input:not([type=hidden])').focus();
    });
  });
  document.querySelectorAll('[data-cancel-edit]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      var form = btn.closest('tr');
      form.hidden = true;
      form.previousElementSibling.hidden = false;
    });
  });

  // IP map filter buttons
  var grid = document.querySelector('.ipgrid');
  document.querySelectorAll('[data-filter]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      document.querySelectorAll('[data-filter]').forEach(function (b) { b.classList.remove('active'); });
      btn.classList.add('active');
      if (grid) grid.dataset.filter = btn.dataset.filter;
    });
  });

  // Live search in the IP map
  var search = document.getElementById('ipsearch');
  if (search && grid) {
    search.addEventListener('input', function () {
      var q = search.value.trim().toLowerCase();
      grid.querySelectorAll('.tile').forEach(function (t) {
        t.classList.toggle('dim', q !== '' && t.dataset.search.indexOf(q) === -1);
      });
    });
  }

  // Confirmation for destructive buttons
  document.querySelectorAll('[data-confirm]').forEach(function (el) {
    el.addEventListener('click', function (e) {
      if (!window.confirm(el.dataset.confirm)) e.preventDefault();
    });
  });

  // Select-all checkbox in the check page
  var all = document.getElementById('fix-all');
  if (all) {
    all.addEventListener('change', function () {
      document.querySelectorAll('input[name=fix]').forEach(function (c) { c.checked = all.checked; });
    });
  }

  // Show a busy state on long running buttons (ping scan, save)
  document.querySelectorAll('[data-busy]').forEach(function (btn) {
    btn.closest('form').addEventListener('submit', function () {
      btn.disabled = true;
      btn.textContent = btn.dataset.busy;
    });
  });
})();
