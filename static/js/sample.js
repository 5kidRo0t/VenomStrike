document.querySelectorAll('.copy-value').forEach(button => {
  button.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(button.dataset.copy);
      button.textContent = 'Copied';
      setTimeout(() => {button.textContent = 'Copy';}, 1200);
    } catch { button.textContent = 'Copy failed'; }
  });
});
