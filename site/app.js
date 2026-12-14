(() => {
  "use strict";

  const CODE_BLOCKS_MAX = 32;
  const COPY_RESET_DELAY_MS = 1800;

  const COPY_STATE = Object.freeze({
    IDLE: "idle",
    COPYING: "copying",
    COPIED: "copied",
    FAILED: "failed",
  });

  const COPY_LABEL = Object.freeze({
    idle: "Copy",
    copying: "Copy",
    copied: "Copied",
    failed: "Failed",
  });

  const COPY_TRANSITIONS = Object.freeze({
    idle: Object.freeze(["copying"]),
    copying: Object.freeze(["copied", "failed"]),
    copied: Object.freeze(["copying", "idle"]),
    failed: Object.freeze(["copying", "idle"]),
  });

  function assert(condition, message) {
    if (!condition) {
      throw new Error(message);
    }
  }

  function create_status_announcer(status_element) {
    assert(status_element !== null, "copy-status element missing");
    assert(status_element.nodeType === Node.ELEMENT_NODE, "copy-status must be an element");

    let clear_timer_id = null;
    let announce_frame_id = null;

    return function announce(message) {
      assert(typeof message === "string", "status message must be a string");
      assert(message.length > 0, "status message must be non-empty");

      if (announce_frame_id !== null) {
        window.cancelAnimationFrame(announce_frame_id);
        announce_frame_id = null;
      }
      if (clear_timer_id !== null) {
        window.clearTimeout(clear_timer_id);
        clear_timer_id = null;
      }

      status_element.textContent = "";
      announce_frame_id = window.requestAnimationFrame(() => {
        announce_frame_id = null;
        status_element.textContent = message;
        clear_timer_id = window.setTimeout(() => {
          status_element.textContent = "";
          clear_timer_id = null;
        }, COPY_RESET_DELAY_MS);
      });
    };
  }

  function step_heading_text(wrap_element) {
    assert(wrap_element !== null, "code-wrap element missing");
    const explicit_label = wrap_element.getAttribute("data-copy-label");
    if (explicit_label !== null) {
      const trimmed_label = explicit_label.trim();
      assert(trimmed_label.length > 0, "data-copy-label must be non-empty");
      return trimmed_label;
    }
    const container = wrap_element.closest(".step-card, .usage-box");
    assert(container !== null, "code-wrap must be inside a step-card or usage-box");
    const heading = container.querySelector("h3");
    assert(heading !== null, "code-wrap container must have an h3 heading");
    const title = heading.textContent.trim();
    assert(title.length > 0, "code-wrap heading must be non-empty");
    return title;
  }

  function copy_with_textarea(text) {
    assert(typeof text === "string", "clipboard text must be a string");
    assert(document.body !== null, "document body missing");

    const active_element = document.activeElement;
    const textarea = document.createElement("textarea");
    textarea.value = text;
    textarea.setAttribute("readonly", "");
    textarea.style.position = "fixed";
    textarea.style.top = "0";
    textarea.style.left = "-9999px";
    textarea.style.opacity = "0";

    document.body.appendChild(textarea);
    let copied = false;
    try {
      textarea.focus({ preventScroll: true });
      textarea.select();
      textarea.setSelectionRange(0, textarea.value.length);
      copied = typeof document.execCommand === "function" && document.execCommand("copy");
    } finally {
      textarea.remove();
      if (active_element instanceof HTMLElement) {
        active_element.focus({ preventScroll: true });
      }
    }

    if (!copied) {
      throw new Error("clipboard copy command failed");
    }
  }

  async function write_clipboard_text(text) {
    assert(typeof text === "string", "clipboard text must be a string");
    assert(text.length > 0, "clipboard text must be non-empty");

    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      try {
        await navigator.clipboard.writeText(text);
        return;
      } catch {
        copy_with_textarea(text);
        return;
      }
    }

    copy_with_textarea(text);
  }

  function transition_copy_state(controller, next_state) {
    assert(Object.hasOwn(COPY_LABEL, next_state), "unknown copy state");
    assert(
      COPY_TRANSITIONS[controller.state].includes(next_state),
      `illegal copy state transition: ${controller.state} -> ${next_state}`,
    );

    if (controller.reset_timer_id !== null) {
      window.clearTimeout(controller.reset_timer_id);
      controller.reset_timer_id = null;
    }

    controller.state = next_state;
    controller.button.textContent = COPY_LABEL[next_state];
    controller.button.setAttribute("aria-busy", String(next_state === COPY_STATE.COPYING));

    if (next_state === COPY_STATE.COPIED || next_state === COPY_STATE.FAILED) {
      controller.reset_timer_id = window.setTimeout(() => {
        controller.reset_timer_id = null;
        transition_copy_state(controller, COPY_STATE.IDLE);
      }, COPY_RESET_DELAY_MS);
      assert(controller.reset_timer_id !== null, "timed state must hold a reset timer");
    } else {
      assert(controller.reset_timer_id === null, "untimed state must not hold a reset timer");
    }
  }

  function attach_copy_button(wrap_element, announce) {
    const code_element = wrap_element.querySelector("code");
    assert(code_element !== null, "code-wrap missing code element");

    const command_text = code_element.textContent.trim();
    assert(command_text.length > 0, "code block text must be non-empty");

    const step_title = step_heading_text(wrap_element);

    const button = document.createElement("button");
    button.type = "button";
    button.className = "copy-btn";
    button.textContent = COPY_LABEL[COPY_STATE.IDLE];
    button.setAttribute("aria-label", `Copy commands: ${step_title}`);

    const controller = {
      button,
      state: COPY_STATE.IDLE,
      reset_timer_id: null,
    };

    button.addEventListener("click", async () => {
      if (controller.state === COPY_STATE.COPYING) {
        return;
      }

      transition_copy_state(controller, COPY_STATE.COPYING);
      try {
        await write_clipboard_text(command_text);
        transition_copy_state(controller, COPY_STATE.COPIED);
        announce(`Copied ${step_title} commands to clipboard.`);
      } catch {
        transition_copy_state(controller, COPY_STATE.FAILED);
        announce(`Could not copy ${step_title} commands to clipboard.`);
      }
    });

    wrap_element.classList.add("has-copy");
    wrap_element.appendChild(button);
  }

  const announce = create_status_announcer(document.getElementById("copy-status"));
  const code_blocks = document.querySelectorAll(".code-wrap");
  assert(code_blocks.length > 0, "expected at least one code-wrap block");
  assert(code_blocks.length <= CODE_BLOCKS_MAX, "code-wrap block count exceeds bound");

  for (let block_index = 0; block_index < code_blocks.length; block_index += 1) {
    attach_copy_button(code_blocks[block_index], announce);
  }
})();
