// Injected into the page on an explicit user click. Must stay self-contained (it is serialised by chrome.scripting).
export function fillForm(username, password) {
  const visible = (el) => { const r = el.getBoundingClientRect(), cs = getComputedStyle(el); return r.width > 0 && r.height > 0 && cs.visibility !== "hidden" && cs.display !== "none" && !el.disabled && !el.readOnly; };
  const setValue = (el, value) => {
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set.call(el, value);
    el.dispatchEvent(new Event("input", { bubbles: true })); el.dispatchEvent(new Event("change", { bubbles: true }));
  };
  const pw = [...document.querySelectorAll("input[type=password]")].filter(visible)[0] || null;
  const scope = pw?.form || document;
  const texts = [...scope.querySelectorAll("input")].filter(el => visible(el) && ["text", "email", "tel", ""].includes((el.getAttribute("type") || "text").toLowerCase()));
  let user = null;
  if (pw) { const before = texts.filter(el => el.compareDocumentPosition(pw) & Node.DOCUMENT_POSITION_FOLLOWING); user = before[before.length - 1] || null; }
  else user = texts.find(el => /user|email|login|mail|account/i.test(`${el.name} ${el.id} ${el.autocomplete}`)) || texts[0] || null;
  const filled = { user: false, password: false };
  if (user && username) { setValue(user, username); filled.user = true; }
  if (pw && password) { setValue(pw, password); filled.password = true; }
  return filled;
}
