/* CSV upload drag-and-drop & file selection feedback */

(function () {
  "use strict";

  function formatBytes(bytes) {
    if (!bytes) return "0 B";
    if (bytes < 1024) return bytes + " B";
    if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + " KB";
    return (bytes / (1024 * 1024)).toFixed(2) + " MB";
  }

  document.querySelectorAll(".aa-dropzone").forEach(function (zone) {
    const input = zone.querySelector("input[type='file']");
    const statusEl = zone.querySelector(".aa-file-status");
    if (!input) return;

    function updateLabel(file) {
      if (!file) {
        zone.classList.remove("has-file");
        if (statusEl) statusEl.textContent = "Drop .csv file here or click to browse";
        return;
      }
      zone.classList.add("has-file");
      if (statusEl) {
        const strongName = document.createElement("strong");
        strongName.textContent = file.name;
        const sizeText = document.createTextNode(" · " + formatBytes(file.size));
        statusEl.replaceChildren(strongName, sizeText);
      }
    }

    zone.addEventListener("click", function (evt) {
      if (evt.target !== input && evt.target.tagName !== "A") {
        input.click();
      }
    });

    input.addEventListener("change", function () {
      updateLabel(input.files && input.files[0]);
    });

    zone.addEventListener("dragover", function (evt) {
      evt.preventDefault();
      zone.classList.add("dragover");
    });

    zone.addEventListener("dragleave", function () {
      zone.classList.remove("dragover");
    });

    zone.addEventListener("drop", function (evt) {
      evt.preventDefault();
      zone.classList.remove("dragover");
      if (evt.dataTransfer && evt.dataTransfer.files && evt.dataTransfer.files.length) {
        input.files = evt.dataTransfer.files;
        updateLabel(evt.dataTransfer.files[0]);
      }
    });
  });
})();

/* aa-safe-dom: zero innerHTML sinks */
