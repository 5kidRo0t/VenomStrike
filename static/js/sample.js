document.querySelectorAll('.copy-value').forEach(button => {
  button.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(button.dataset.copy);
      button.textContent = 'Copied';
      setTimeout(() => {button.textContent = 'Copy';}, 1200);
    } catch { button.textContent = 'Copy failed'; }
  });
});

document.querySelectorAll('.stored-delete-form').forEach(form => {
  form.addEventListener('submit', event => {
    const filename = form.dataset.deleteFile;
    const message = 'Permanently delete ' + filename + '?\n' +
      'This removes only the selected local file. The sample record and other files are kept. ' +
      'The deleted file will no longer be available to view or download.';
    if (!window.confirm(message)) {
      event.preventDefault();
      return;
    }
    form.elements.confirmed.value = 'yes';
  });
});
