(() => {
  // This closure lives in the extension's isolated world for this document.
  if (globalThis.oneNodFieldsInstalled) return;
  globalThis.oneNodFieldsInstalled = true;
  let pending;
  let pendingAction;
  const filledNodes = new WeakSet();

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

  function readInputValue(el) {
    if (el.isContentEditable) return el.textContent || "";
    if (el instanceof HTMLInputElement || el instanceof HTMLTextAreaElement) return el.value;
    return "";
  }

  function isVisible(el) {
    if (!(el instanceof HTMLElement) || !el.isConnected) return false;
    if (el.getClientRects().length === 0) return false;
    const style = getComputedStyle(el);
    return style.display !== "none" && style.visibility !== "hidden" && style.opacity !== "0";
  }

  function isCheckboxVisible(el) {
    if (isVisible(el)) return true;
    if (el instanceof HTMLInputElement && el.labels) {
      for (const label of el.labels) {
        if (isVisible(label)) return true;
      }
    }
    const parentLabel = el.closest("label");
    return Boolean(parentLabel && isVisible(parentLabel));
  }

  function canBindActionButton(el, allowInitiallyDisabled) {
    if (!(el instanceof HTMLElement) || !el.isConnected) return false;
    if (!isVisible(el)) return false;
    if (!allowInitiallyDisabled && (el.matches(":disabled") || el.getAttribute("aria-disabled") === "true")) {
      return false;
    }
    return true;
  }

  function canClick(el) {
    return canBindActionButton(el, false);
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
      const labelText = el.labels && el.labels.length ? extractSafeText(el.labels[0], 120) : "";
      const parentLabel = !labelText ? el.closest("label") : null;
      const closestLabel = parentLabel ? extractSafeText(parentLabel, 120) : "";
      return cleanText(
        labelText || closestLabel || el.getAttribute("aria-label") || el.placeholder || el.name || el.id || "",
        120
      );
    }
    if (el.isContentEditable) {
      const labelledBy = el.getAttribute("aria-labelledby");
      const labelledText = labelledBy
        ? labelledBy
            .split(/\s+/)
            .map((id) => {
              const ref = document.getElementById(id);
              return ref ? extractSafeText(ref, 120) : "";
            })
            .filter(Boolean)
            .join(" ")
        : "";
      const parentLabel = !labelledText ? el.closest("label") : null;
      const closestLabel = parentLabel ? extractSafeText(parentLabel, 120) : "";
      return cleanText(
        labelledText || closestLabel || el.getAttribute("aria-label") || el.getAttribute("data-placeholder") || el.title || el.id || "",
        120
      );
    }
    const svgTitleEl = typeof el.querySelector === "function" ? el.querySelector("svg title") : null;
    const svgTitle = svgTitleEl && !filledNodes.has(svgTitleEl) ? svgTitleEl.textContent || "" : "";
    return cleanText(
      extractSafeText(el, 120) || el.getAttribute("aria-label") || el.title || svgTitle || el.value || "",
      120
    );
  }

  function isSkippedSummaryElement(el) {
    if (!(el instanceof Element)) return true;
    if (filledNodes.has(el)) return true;
    const tag = (el.tagName || "").toUpperCase();
    if (tag === "SCRIPT" || tag === "STYLE" || tag === "NOSCRIPT" ||
        tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" ||
        tag === "DEFS" || tag === "DESC" || tag === "TITLE") {
      return true;
    }
    if (el.isContentEditable) return true;
    const style = getComputedStyle(el);
    return style.display === "none" || style.visibility === "hidden";
  }

  function extractSafeText(root, maxChars) {
    const chunks = [];
    let collected = 0;
    function walk(node) {
      if (collected >= maxChars * 2) return;
      if (node.nodeType === Node.TEXT_NODE) {
        const text = (node.nodeValue || "").trim();
        if (text) {
          chunks.push(text);
          collected += text.length + 1;
        }
        return;
      }
      if (node.nodeType !== Node.ELEMENT_NODE) return;
      if (isSkippedSummaryElement(node)) return;
      for (const child of node.childNodes) {
        walk(child);
        if (collected >= maxChars * 2) return;
      }
    }
    walk(root);
    return cleanText(chunks.join(" "), maxChars);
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
      const text = extractSafeText(root, 400);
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
      if (!isCheckboxVisible(el)) continue;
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
        if (request.frame && location.href !== request.frame) return respond({ status: "target_changed" });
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

        const checkboxSelectors = Array.isArray(request.checkboxes) ? request.checkboxes : [];
        const rawInputs = Array.isArray(request.inputs) ? request.inputs : [];
        const hasPrefill = checkboxSelectors.length > 0 || rawInputs.length > 0;

        const button = find(request.selector);
        if (!canBindActionButton(button, hasPrefill)) return respond({status:"action_missing_or_ambiguous"});

        const checkboxes = checkboxSelectors.map(find);
        if (!checkboxes.every(canCheckbox) || new Set(checkboxes).size !== checkboxes.length)
          return respond({status:"checkbox_missing_or_ambiguous"});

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
          const name = cleanText(elementLabel(inputEls[i]) || inputSelectors[i], 40);
          summaryParts.push(`${name}=${cleanText(inputValues[i], 48)}`);
        }
        function checkboxSnapshot(el, selector) {
          return {
            label: cleanText(elementLabel(el) || selector, 48),
            name: el.name || "",
            value: el.value || "",
          };
        }
        const checkboxSnapshots = checkboxes.map((el, i) => checkboxSnapshot(el, checkboxSelectors[i]));
        for (let i = 0; i < checkboxes.length; i++) {
          summaryParts.push(`check: ${checkboxSnapshots[i].label}`);
        }
        const joinedSummary = summaryParts.join("; ");
        if ([...joinedSummary].length > 240) {
          return respond({status:"inputs_summary_too_long"});
        }
        const inputsSummary = cleanText(joinedSummary, 240);

        pendingAction = {
          id: request.id,
          url: location.href,
          button,
          selector: request.selector,
          actionLabel,
          pageTitle,
          pageSummary,
          hasPrefill,
          checkboxes,
          checkboxSelectors,
          checkboxSnapshots,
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
        const deadlineMs = typeof request.deadline_ms === "number" ? request.deadline_ms : 0;
        if (!deadlineMs || Date.now() > deadlineMs) {
          return respond({status:"approval_expired"});
        }
        function checkboxUnchanged(el, i) {
          const expected = job.checkboxSnapshots[i];
          return (
            canCheckbox(el) &&
            el === find(job.checkboxSelectors[i]) &&
            cleanText(elementLabel(el) || job.checkboxSelectors[i], 48) === expected.label &&
            (el.name || "") === expected.name &&
            (el.value || "") === expected.value
          );
        }
        const currentLabel = job ? (elementLabel(job.button) || job.button.tagName.toLowerCase()) : "";
        const currentTitle = cleanText(document.title || "", 200) || location.host || "Browser page";
        const currentSummary = extractPageSummary();
        if (!job || job.id !== request.id || job.url !== location.href ||
            !canBindActionButton(job.button, job.hasPrefill) || job.button !== find(job.selector) ||
            currentLabel !== job.actionLabel ||
            currentTitle !== job.pageTitle ||
            currentSummary !== job.pageSummary ||
            !job.checkboxes.every((el, i) => checkboxUnchanged(el, i)) ||
            !job.inputs.every((el, i) => canFillNonSecret(el) && el === find(job.inputSelectors[i])))
          return respond({status:"target_changed"});

        for (const [i, el] of job.checkboxes.entries()) {
          if (Date.now() > deadlineMs) return respond({status:"approval_expired"});
          if (location.href !== job.url || !checkboxUnchanged(el, i))
            return respond({status:"target_changed_during_action"});
          if (!el.checked) el.click();
        }
        for (const [i, el] of job.inputs.entries()) {
          if (Date.now() > deadlineMs) return respond({status:"approval_expired"});
          if (location.href !== job.url || !canFillNonSecret(el) || el !== find(job.inputSelectors[i]))
            return respond({status:"target_changed_during_action"});
          write(el, job.inputValues[i]);
        }

        const dispatchClick = () => {
          if (Date.now() > deadlineMs) return respond({status:"approval_expired"});
          const finalLabel = elementLabel(job.button) || job.button.tagName.toLowerCase();
          if (location.href !== job.url || !canClick(job.button) || job.button !== find(job.selector) ||
              finalLabel !== job.actionLabel) {
            return respond({status:"action_unavailable"});
          }
          if (!job.checkboxes.every((el, i) => checkboxUnchanged(el, i) && el.checked) ||
              !job.inputs.every((el, i) => canFillNonSecret(el) && el === find(job.inputSelectors[i]) && readInputValue(el) === job.inputValues[i])) {
            return respond({status:"target_changed_during_action"});
          }
          respond({status:"action_dispatched"});
          job.button.click();
        };

        if (job.hasPrefill) {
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
        filledNodes.add(el);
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
