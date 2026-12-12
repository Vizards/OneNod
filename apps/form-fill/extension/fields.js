(() => {
  // This closure lives in the extension's isolated world for this document.
  if (globalThis.oneNodFieldsInstalled) return;
  globalThis.oneNodFieldsInstalled = true;
  let pending;
  let pendingAction;

  function queryAllDeep(selector) {
    const matches = [];
    function visit(root) {
      try {
        matches.push(...root.querySelectorAll(selector));
      } catch {
        return;
      }
      for (const el of root.querySelectorAll("*")) if (el.shadowRoot) visit(el.shadowRoot);
    }
    visit(document);
    return matches;
  }

  function find(selector) {
    const matches = queryAllDeep(selector);
    return matches.length === 1 ? matches[0] : null;
  }

  function canFill(el) {
    if (!el || !el.isConnected || el.matches(":disabled") || el.readOnly) return false;
    return el instanceof HTMLTextAreaElement || el.isContentEditable ||
      (el instanceof HTMLInputElement &&
       ["text","password","email","search","url","tel","number"].includes(el.type));
  }

  function canFillNonSecret(el) {
    if (!canFill(el)) return false;
    if (el instanceof HTMLInputElement && el.type === "password") return false;
    return true;
  }

  function isVisible(el) {
    if (!(el instanceof HTMLElement) || !el.isConnected) return false;
    if (el.getClientRects().length === 0) return false;
    const style = getComputedStyle(el);
    return style.display !== "none" && style.visibility !== "hidden" && style.opacity !== "0";
  }

  function canClick(el) {
    if (!(el instanceof HTMLElement) || !el.isConnected) return false;
    if (el.matches(":disabled") || el.getAttribute("aria-disabled") === "true") return false;
    return isVisible(el);
  }

  function canCheckbox(el) {
    return el instanceof HTMLInputElement && el.type === "checkbox" &&
      el.isConnected && !el.matches(":disabled");
  }

  function cleanText(value, maxLen) {
    let raw = "";
    for (const ch of String(value || "")) {
      const cp = ch.codePointAt(0);
      raw += cp < 0x20 || cp === 0x7f ? " " : ch;
    }
    const text = raw.replace(/\s+/g, " ").trim();
    if (!text) return "";
    const chars = [...text];
    return chars.length > maxLen ? chars.slice(0, Math.max(1, maxLen - 1)).join("") + "…" : text;
  }

  function elementLabel(el) {
    if (el instanceof HTMLInputElement && ["submit", "button"].includes(el.type)) {
      return cleanText(el.value || el.getAttribute("aria-label") || el.title || "", 120);
    }
    if (el instanceof HTMLInputElement || el instanceof HTMLTextAreaElement) {
      const labelText = el.labels && el.labels.length ? el.labels[0].innerText : "";
      const closestLabel = !labelText && el.closest("label") ? el.closest("label").innerText : "";
      return cleanText(
        labelText || closestLabel || el.getAttribute("aria-label") || el.placeholder || el.name || el.id || "",
        120
      );
    }
    return cleanText(
      el.innerText || el.textContent || el.getAttribute("aria-label") || el.title || el.value || "",
      120
    );
  }

  function extractPageSummary() {
    const roots = [
      document.querySelector("main"),
      document.querySelector("[role='main']"),
      document.querySelector("form"),
      document.querySelector("article"),
      document.body,
    ];
    for (const root of roots) {
      if (!(root instanceof HTMLElement)) continue;
      const text = cleanText(root.innerText || "", 400);
      if (text) return text;
    }
    return "";
  }

  function uniqueSelector(el) {
    if (!(el instanceof Element)) return null;
    if (el.id) {
      const sel = "#" + CSS.escape(el.id);
      if (find(sel) === el) return sel;
    }
    const tag = el.tagName.toLowerCase();
    for (const attr of ["data-testid", "data-test", "name", "aria-label"]) {
      const val = el.getAttribute(attr);
      if (val && val.length <= 80 && !val.includes('"') && !val.includes("\\")) {
        const sel = `${tag}[${attr}="${val}"]`;
        if (find(sel) === el) return sel;
      }
    }
    if (el instanceof HTMLInputElement || el instanceof HTMLButtonElement) {
      const type = el.getAttribute("type");
      if (type) {
        const sel = `${tag}[type="${type}"]`;
        if (find(sel) === el) return sel;
      }
    }
    if (el.classList && el.classList.length > 0) {
      const classes = Array.from(el.classList).slice(0, 3).map(c => "." + CSS.escape(c)).join("");
      const sel = tag + classes;
      if (find(sel) === el) return sel;
    }
    const parts = [];
    let current = el;
    for (let depth = 0; depth < 8 && current && current.nodeType === Node.ELEMENT_NODE; depth++) {
      const curTag = current.tagName.toLowerCase();
      if (current.id) {
        parts.unshift("#" + CSS.escape(current.id));
        const candidate = parts.join(" > ");
        if (find(candidate) === el) return candidate;
        break;
      }
      const parent = current.parentElement;
      if (!parent) {
        parts.unshift(curTag);
        break;
      }
      const sameTag = Array.from(parent.children).filter(child => child.tagName === current.tagName);
      const piece = sameTag.length === 1
        ? curTag
        : `${curTag}:nth-of-type(${sameTag.indexOf(current) + 1})`;
      parts.unshift(piece);
      const candidate = parts.join(" > ");
      if (find(candidate) === el) return candidate;
      current = parent;
    }
    const finalSel = parts.join(" > ");
    return finalSel && find(finalSel) === el ? finalSel : null;
  }

  function inspectDocument() {
    // Strictly read-only: never reads password values, document.cookie, or Web Storage.
    const seenButtons = new Set();
    const buttons = [];
    for (const el of queryAllDeep('button, input[type="submit"], input[type="button"], [role="button"], a[href]')) {
      if (buttons.length >= 25) break;
      if (!(el instanceof HTMLElement) || seenButtons.has(el) || !isVisible(el)) continue;
      if (el.tagName === "A" && el.getAttribute("role") !== "button" &&
          !/btn|button|authorize|allow|approve|confirm|continue/i.test(el.className + " " + elementLabel(el))) {
        continue;
      }
      const selector = uniqueSelector(el);
      if (!selector) continue;
      seenButtons.add(el);
      buttons.push({
        selector,
        text: elementLabel(el),
        tag: el.tagName.toLowerCase(),
        type: el.getAttribute("type") || "",
        disabled: el.matches(":disabled") || el.getAttribute("aria-disabled") === "true",
      });
    }

    const checkboxes = [];
    for (const el of queryAllDeep('input[type="checkbox"]')) {
      if (checkboxes.length >= 20) break;
      if (!(el instanceof HTMLInputElement)) continue;
      const selector = uniqueSelector(el);
      if (!selector) continue;
      checkboxes.push({
        selector,
        label: elementLabel(el),
        checked: el.checked,
        disabled: el.matches(":disabled"),
      });
    }

    const inputs = [];
    for (const el of queryAllDeep('input:not([type="hidden"]):not([type="checkbox"]):not([type="radio"]):not([type="submit"]):not([type="button"]), textarea')) {
      if (inputs.length >= 20) break;
      if (!(el instanceof HTMLInputElement || el instanceof HTMLTextAreaElement)) continue;
      if (!isVisible(el)) continue;
      const selector = uniqueSelector(el);
      if (!selector) continue;
      const isPassword = el instanceof HTMLInputElement && el.type === "password";
      inputs.push({
        selector,
        label: elementLabel(el),
        type: el instanceof HTMLInputElement ? el.type : "textarea",
        ...(isPassword ? { secret: true } : { has_value: Boolean(el.value) }),
        disabled: el.matches(":disabled") || el.readOnly,
      });
    }

    return {
      status: "inspected",
      page_title: cleanText(document.title || "", 200),
      page_summary: extractPageSummary(),
      buttons,
      checkboxes,
      inputs,
    };
  }

  function write(el, value) {
    if (el.isContentEditable) el.textContent = value;
    else {
      const prototype = el instanceof HTMLInputElement ? HTMLInputElement.prototype : HTMLTextAreaElement.prototype;
      Object.getOwnPropertyDescriptor(prototype, "value").set.call(el, value);
    }
    el.dispatchEvent(new Event("input", { bubbles: true, composed: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
  }

  chrome.runtime.onMessage.addListener((request, sender, respond) => {
    if (sender.id !== chrome.runtime.id) return;
    try {
      if (request.op === "inspect") {
        return respond(inspectDocument());
      }
      if (request.op === "prepare") {
        pending = null;
        pendingAction = null;
        if (location.href !== request.frame) return respond({status:"target_changed"});
        const fields = request.fields.map(find);
        if (!fields.every(canFill) || new Set(fields).size !== fields.length)
          return respond({status:"field_missing_or_ambiguous"});
        const submit = request.submit ? find(request.submit) : null;
        if (request.submit && !(submit instanceof HTMLElement))
          return respond({status:"submit_missing_or_ambiguous"});
        pending = { id:request.id, url:location.href, fields, selectors:request.fields,
          submit, submitSelector:request.submit };
        return respond({status:"ready"});
      }
      if (request.op === "prepare_action") {
        pending = null;
        pendingAction = null;
        if (location.href !== request.frame) return respond({status:"target_changed"});
        const button = find(request.selector);
        if (!canClick(button)) return respond({status:"action_missing_or_ambiguous"});

        const checkboxSelectors = Array.isArray(request.checkboxes) ? request.checkboxes : [];
        const checkboxes = checkboxSelectors.map(find);
        if (!checkboxes.every(canCheckbox) || new Set(checkboxes).size !== checkboxes.length)
          return respond({status:"checkbox_missing_or_ambiguous"});

        const rawInputs = Array.isArray(request.inputs) ? request.inputs : [];
        const inputSelectors = [];
        const inputValues = [];
        const inputEls = [];
        for (const pair of rawInputs) {
          if (!Array.isArray(pair) || pair.length !== 2) return respond({status:"input_missing_or_ambiguous"});
          const [css, val] = pair;
          const el = find(css);
          if (el instanceof HTMLInputElement && el.type === "password")
            return respond({status:"password_input_rejected"});
          if (!canFillNonSecret(el)) return respond({status:"input_missing_or_ambiguous"});
          inputSelectors.push(css);
          inputValues.push(String(val));
          inputEls.push(el);
        }
        if (new Set(inputEls).size !== inputEls.length)
          return respond({status:"input_missing_or_ambiguous"});

        const actionLabel = elementLabel(button) || button.tagName.toLowerCase();
        const pageTitle = cleanText(document.title || "", 200) || location.host || "Browser page";
        const pageSummary = extractPageSummary();
        const summaryParts = [];
        for (let i = 0; i < inputEls.length; i++) {
          const name = elementLabel(inputEls[i]) || inputSelectors[i];
          summaryParts.push(`${name}=${cleanText(inputValues[i], 64)}`);
        }
        for (let i = 0; i < checkboxes.length; i++) {
          const name = elementLabel(checkboxes[i]) || checkboxSelectors[i];
          summaryParts.push(`check: ${name}`);
        }
        const inputsSummary = cleanText(summaryParts.join("; "), 240);

        pendingAction = {
          id: request.id,
          url: location.href,
          button,
          selector: request.selector,
          checkboxes,
          checkboxSelectors,
          inputs: inputEls,
          inputSelectors,
          inputValues,
        };
        return respond({
          status: "ready",
          facts: {
            action_label: actionLabel,
            page_title: pageTitle,
            ...(pageSummary ? { page_summary: pageSummary } : {}),
            ...(inputsSummary ? { inputs_summary: inputsSummary } : {}),
          },
        });
      }
      if (request.op === "apply_action") {
        const job = pendingAction;
        pendingAction = null;
        if (!job || job.id !== request.id || job.url !== location.href ||
            !canClick(job.button) || job.button !== find(job.selector) ||
            !job.checkboxes.every((el, i) => canCheckbox(el) && el === find(job.checkboxSelectors[i])) ||
            !job.inputs.every((el, i) => canFillNonSecret(el) && el === find(job.inputSelectors[i])))
          return respond({status:"target_changed"});

        for (const [i, el] of job.checkboxes.entries()) {
          if (location.href !== job.url || !canCheckbox(el) || el !== find(job.checkboxSelectors[i]))
            return respond({status:"target_changed_during_action"});
          if (!el.checked) el.click();
        }
        for (const [i, el] of job.inputs.entries()) {
          if (location.href !== job.url || !canFillNonSecret(el) || el !== find(job.inputSelectors[i]))
            return respond({status:"target_changed_during_action"});
          write(el, job.inputValues[i]);
        }

        const dispatchClick = () => {
          if (location.href !== job.url || !canClick(job.button) || job.button !== find(job.selector))
            return respond({status:"action_unavailable"});
          respond({status:"action_dispatched"});
          job.button.click();
        };

        if (job.checkboxes.length > 0 || job.inputs.length > 0) {
          setTimeout(dispatchClick, 0);
          return true;
        }
        dispatchClick();
        return;
      }
      if (request.op !== "apply") return;
      const job = pending;
      pending = null;
      if (!job || job.id !== request.id || job.url !== location.href ||
          job.fields.length !== request.values.length ||
          !job.fields.every((el,i) => canFill(el) && el === find(job.selectors[i])) ||
          (job.submit && job.submit !== find(job.submitSelector)))
        return respond({status:"target_changed"});
      for (const [i, el] of job.fields.entries()) {
        if (location.href !== job.url || !canFill(el) || el !== find(job.selectors[i]))
          return respond({status:"target_changed_during_fill"});
        write(el, request.values[i]);
      }
      if (!job.submit) return respond({status:"filled"});
      // Let framework updates settle, then use the site's ordinary submit control.
      setTimeout(() => {
        if (location.href !== job.url || !job.submit.isConnected ||
            job.submit !== find(job.submitSelector) || job.submit.matches(":disabled"))
          return respond({status:"filled_submit_unavailable"});
        respond({status:"submit_dispatched"});
        job.submit.click();
      }, 0);
      return true;
    } catch {
      respond({status:"field_operation_failed"});
    }
  });
})();
