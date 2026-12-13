(() => {
  if (!navigator.clipboard || typeof navigator.clipboard.writeText !== "function") {
    return;
  }

  const status = document.getElementById("copy-status");
  const blocks = document.querySelectorAll(".code-wrap");

  blocks.forEach((wrap) => {
    const code = wrap.querySelector("code");
    if (!code) {
      return;
    }

    const button = document.createElement("button");
    button.type = "button";
    button.className = "copy-btn";
    button.textContent = "Copy";
    button.setAttribute("aria-label", "Copy commands to clipboard");

    let resetTimer = null;

    button.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(code.textContent.trim());
        button.textContent = "Copied";
        if (status) {
          status.textContent = "Commands copied to clipboard.";
        }
      } catch {
        button.textContent = "Failed";
        if (status) {
          status.textContent = "Could not copy commands to clipboard.";
        }
      }
      if (resetTimer !== null) {
        window.clearTimeout(resetTimer);
      }
      resetTimer = window.setTimeout(() => {
        button.textContent = "Copy";
        resetTimer = null;
      }, 1800);
    });

    wrap.classList.add("has-copy");
    wrap.appendChild(button);
  });
})();
