document.addEventListener('DOMContentLoaded', () => {
  document.getElementById('btn-exec-print')?.addEventListener('click', () => {
    window.print();
  });
});
