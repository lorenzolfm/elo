(() => {
  "use strict";

  const CODE_BLOCKS_MAX = 32;
  const ARIA_LABEL_IDS_MAX = 4;
  const INSTALL_TABS_MAX = 8;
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

  const COPY_CONTEXT_PREFIX = Object.freeze({
    idle: " ",
    copying: " ",
    copied: " ",
    failed: " to copy ",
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

  function copy_label_text(wrap_element) {
    assert(wrap_element !== null, "code-wrap element missing");
    const explicit_label = wrap_element.getAttribute("data-copy-label");
    assert(explicit_label !== null, "code-wrap missing data-copy-label");
    const trimmed_label = explicit_label.trim();
    assert(trimmed_label.length > 0, "data-copy-label must be non-empty");
    return trimmed_label;
  }

  function region_label_text(pre_element) {
    assert(pre_element !== null, "code-wrap missing pre element");
    assert(pre_element.getAttribute("tabindex") === "0", "code pre must be keyboard focusable");
    assert(pre_element.getAttribute("role") === "region", "code pre must have role=region");

    const labelledby = pre_element.getAttribute("aria-labelledby");
    assert(labelledby !== null, "code pre missing aria-labelledby");
    const label_ids = labelledby.trim().split(/\s+/).filter((token) => token.length > 0);
    assert(label_ids.length > 0, "code pre aria-labelledby must be non-empty");
    assert(label_ids.length <= ARIA_LABEL_IDS_MAX, "code pre aria-labelledby exceeds bound");

    const parts = [];
    for (let id_index = 0; id_index < label_ids.length; id_index += 1) {
      const label_id = label_ids[id_index];
      const target = document.getElementById(label_id);
      assert(target !== null, `missing aria-labelledby target: ${label_id}`);
      const target_text = target.textContent.trim();
      assert(target_text.length > 0, `empty aria-labelledby target: ${label_id}`);
      parts.push(target_text);
    }

    const resolved = parts.join(" ");
    assert(resolved.length > 0, "code pre region label must be non-empty");
    return resolved;
  }

  function copy_with_textarea(text) {
    assert(typeof text === "string", "clipboard text must be a string");
    assert(text.length > 0, "clipboard text must be non-empty");
    assert(document.body !== null, "document body missing");

    const active_element = document.activeElement;
    const textarea = document.createElement("textarea");
    textarea.value = text;
    textarea.className = "copy-fallback";
    textarea.tabIndex = -1;
    textarea.setAttribute("readonly", "");

    document.body.appendChild(textarea);
    let copied = false;
    try {
      textarea.focus({ preventScroll: true });
      textarea.select();
      textarea.setSelectionRange(0, textarea.value.length);
      if (typeof document.execCommand === "function") {
        copied = document.execCommand("copy");
      }
    } catch {
      copied = false;
    } finally {
      textarea.remove();
      if (
        active_element instanceof HTMLElement &&
        active_element !== document.body &&
        active_element.isConnected
      ) {
        active_element.focus({ preventScroll: true });
      }
    }

    assert(!textarea.isConnected, "temporary copy textarea must be removed");
    assert(typeof copied === "boolean", "copy result must be a boolean");
    return copied;
  }

  async function write_clipboard_text(text) {
    assert(typeof text === "string", "clipboard text must be a string");
    assert(text.length > 0, "clipboard text must be non-empty");

    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      try {
        await navigator.clipboard.writeText(text);
        return true;
      } catch {
        return copy_with_textarea(text);
      }
    }

    return copy_with_textarea(text);
  }

  function transition_copy_state(controller, next_state) {
    assert(Object.hasOwn(COPY_LABEL, next_state), "unknown copy state");
    assert(Object.hasOwn(COPY_CONTEXT_PREFIX, next_state), "unknown copy context state");
    assert(
      COPY_TRANSITIONS[controller.state].includes(next_state),
      `illegal copy state transition: ${controller.state} -> ${next_state}`,
    );
    assert(
      controller.label_span.parentNode === controller.button,
      "copy label span must belong to copy button",
    );
    assert(
      controller.context_span.parentNode === controller.button,
      "copy context span must belong to copy button",
    );
    assert(
      !controller.button.hasAttribute("aria-label"),
      "copy button must derive name from DOM",
    );
    assert(typeof controller.copy_label === "string", "copy label must be a string");
    assert(controller.copy_label.length > 0, "copy label must be non-empty");

    if (controller.reset_timer_id !== null) {
      window.clearTimeout(controller.reset_timer_id);
      controller.reset_timer_id = null;
    }

    controller.state = next_state;
    controller.label_span.textContent = COPY_LABEL[next_state];
    controller.context_span.textContent = `${COPY_CONTEXT_PREFIX[next_state]}${controller.copy_label}`;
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

  function attach_copy_button(wrap_element, pre_element, copy_label, announce) {
    assert(wrap_element !== null, "code-wrap element missing");
    assert(pre_element !== null, "code-wrap missing pre element");
    assert(pre_element.parentNode === wrap_element, "code pre must be a direct child of code-wrap");
    assert(typeof copy_label === "string", "copy label must be a string");
    assert(copy_label.length > 0, "copy label must be non-empty");
    assert(typeof announce === "function", "status announcer must be a function");
    assert(wrap_element.querySelector(".copy-btn") === null, "code-wrap already has a copy button");
    assert(wrap_element.querySelector(".code-toolbar") === null, "code-wrap already has a toolbar");

    const code_element = pre_element.querySelector("code");
    assert(code_element !== null, "code-wrap missing code element");

    const command_text = code_element.textContent.trim();
    assert(command_text.length > 0, "code block text must be non-empty");

    const button = document.createElement("button");
    button.type = "button";
    button.className = "copy-btn";
    const label_span = document.createElement("span");
    label_span.textContent = COPY_LABEL[COPY_STATE.IDLE];

    const context_span = document.createElement("span");
    context_span.className = "sr-only";
    context_span.textContent = `${COPY_CONTEXT_PREFIX[COPY_STATE.IDLE]}${copy_label}`;

    button.append(label_span, context_span);
    assert(label_span.parentNode === button, "copy label span must belong to copy button");
    assert(context_span.parentNode === button, "copy context span must belong to copy button");

    const controller = {
      button,
      label_span,
      context_span,
      copy_label,
      state: COPY_STATE.IDLE,
      reset_timer_id: null,
    };

    button.addEventListener("click", async () => {
      if (controller.state === COPY_STATE.COPYING) {
        return;
      }

      transition_copy_state(controller, COPY_STATE.COPYING);
      const copied = await write_clipboard_text(command_text);
      assert(typeof copied === "boolean", "clipboard write result must be a boolean");
      if (copied) {
        transition_copy_state(controller, COPY_STATE.COPIED);
        announce(`Copied ${copy_label} to clipboard.`);
      } else {
        transition_copy_state(controller, COPY_STATE.FAILED);
        announce(`Could not copy ${copy_label} to clipboard.`);
      }
    });

    const toolbar = document.createElement("div");
    toolbar.className = "code-toolbar";
    toolbar.appendChild(button);

    wrap_element.insertBefore(toolbar, pre_element);
    assert(toolbar.parentNode === wrap_element, "toolbar must be attached to code-wrap");
    assert(toolbar.nextElementSibling === pre_element, "toolbar must precede pre element");
  }

  function init_install_tabs() {
    const switcher = document.querySelector(".install-switcher");
    assert(switcher !== null, "install-switcher element missing");

    const tablist = switcher.querySelector('.install-tabs[role="tablist"]');
    assert(tablist !== null, "install-tabs tablist missing");

    const tabs = Array.from(tablist.querySelectorAll(':scope > button[role="tab"]'));
    assert(tabs.length > 0, "expected at least one install tab");
    assert(tabs.length <= INSTALL_TABS_MAX, "install tab count exceeds bound");

    const panels = [];
    const seen_panel_ids = new Set();
    let initial_index = -1;

    for (let tab_index = 0; tab_index < tabs.length; tab_index += 1) {
      const tab = tabs[tab_index];
      const tab_id = tab.id.trim();
      assert(tab_id.length > 0, "install tab missing id");

      const panel_id = tab.getAttribute("aria-controls");
      assert(panel_id !== null && panel_id.trim().length > 0, `install tab missing aria-controls: ${tab_id}`);
      assert(!seen_panel_ids.has(panel_id), `duplicate install tab aria-controls: ${panel_id}`);
      seen_panel_ids.add(panel_id);

      const panel = document.getElementById(panel_id);
      assert(panel !== null, `missing install tabpanel: ${panel_id}`);
      assert(panel.getAttribute("role") === "tabpanel", `install panel missing role=tabpanel: ${panel_id}`);
      assert(
        panel.getAttribute("aria-labelledby") === tab_id,
        `install panel aria-labelledby mismatch: ${panel_id}`,
      );
      panels.push(panel);

      if (tab.getAttribute("aria-selected") === "true") {
        assert(initial_index === -1, "multiple install tabs marked aria-selected=true");
        initial_index = tab_index;
      }
    }

    assert(initial_index >= 0, "expected one initially selected install tab");

    function activate_tab(next_index, move_focus) {
      assert(Number.isInteger(next_index), "tab index must be an integer");
      assert(next_index >= 0 && next_index < tabs.length, "tab index out of bounds");
      assert(typeof move_focus === "boolean", "move_focus must be a boolean");

      for (let tab_index = 0; tab_index < tabs.length; tab_index += 1) {
        const is_active = tab_index === next_index;
        tabs[tab_index].setAttribute("aria-selected", String(is_active));
        tabs[tab_index].tabIndex = is_active ? 0 : -1;
        panels[tab_index].hidden = !is_active;
      }

      if (move_focus) {
        tabs[next_index].focus();
      }
    }

    for (let tab_index = 0; tab_index < tabs.length; tab_index += 1) {
      tabs[tab_index].addEventListener("click", () => {
        activate_tab(tab_index, false);
      });

      tabs[tab_index].addEventListener("keydown", (event) => {
        let target_index = -1;
        if (event.key === "ArrowRight") {
          target_index = (tab_index + 1) % tabs.length;
        } else if (event.key === "ArrowLeft") {
          target_index = (tab_index - 1 + tabs.length) % tabs.length;
        } else if (event.key === "Home") {
          target_index = 0;
        } else if (event.key === "End") {
          target_index = tabs.length - 1;
        }

        if (target_index >= 0) {
          event.preventDefault();
          activate_tab(target_index, true);
        }
      });
    }

    tablist.hidden = false;
    switcher.dataset.tabsReady = "true";
    activate_tab(initial_index, false);
  }

  init_install_tabs();

  const announce = create_status_announcer(document.getElementById("copy-status"));
  const code_blocks = document.querySelectorAll(".code-wrap");
  assert(code_blocks.length > 0, "expected at least one code-wrap block");
  assert(code_blocks.length <= CODE_BLOCKS_MAX, "code-wrap block count exceeds bound");

  const seen_labels = new Set();
  const seen_region_labels = new Set();
  for (let block_index = 0; block_index < code_blocks.length; block_index += 1) {
    const wrap_element = code_blocks[block_index];
    const copy_label = copy_label_text(wrap_element);
    assert(!seen_labels.has(copy_label), `duplicate data-copy-label: ${copy_label}`);
    seen_labels.add(copy_label);

    assert(wrap_element.querySelectorAll("pre").length === 1, "code-wrap must contain one pre element");
    const pre_element = wrap_element.querySelector(":scope > pre");
    assert(pre_element !== null, "code-wrap missing direct pre element");
    assert(pre_element.parentNode === wrap_element, "code pre must be a direct child of code-wrap");

    const region_label = region_label_text(pre_element);
    assert(!seen_region_labels.has(region_label), `duplicate code region label: ${region_label}`);
    seen_region_labels.add(region_label);

    attach_copy_button(wrap_element, pre_element, copy_label, announce);
  }
})();
