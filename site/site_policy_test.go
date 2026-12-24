package site_test

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestSitePolicySyncAndThemeToggle(t *testing.T) {
	fariRaw, err := os.ReadFile("site_policy.fari")
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(fariRaw)
	wantHeader := "// Source SHA256: " + hex.EncodeToString(sum[:])

	jsRaw, err := os.ReadFile("site.js")
	if err != nil {
		t.Fatal(err)
	}
	jsStr := string(jsRaw)
	if !strings.Contains(jsStr, "/* BEGIN faric app -experimental-app -profile js -global __vestigiumSitePolicy site_policy.fari */") ||
		!strings.Contains(jsStr, wantHeader) ||
		!strings.Contains(jsStr, "/* END faric app */") {
		t.Fatalf("site.js embedded site_policy.fari block out of sync (want %s)", wantHeader)
	}

	gjs, err := exec.LookPath("gjs")
	if err != nil {
		t.Skip("needs gjs")
	}
	script := `
function assert(c, m) { if (!c) throw new Error("FAIL: " + m); }
function mkEl(opts) {
  opts = opts || {};
  const attrs = Object.assign({}, opts.attrs || {});
  const listeners = {};
  const classes = new Set();
  return {
    id: opts.id || "", hidden: Boolean(opts.hidden), textContent: opts.textContent || "",
    value: opts.value || "", defaultValue: opts.defaultValue || "", offsetHeight: 40,
    dataset: Object.assign({}, opts.dataset || {}), style: {},
    classList: {
      add(c) { classes.add(c); },
      contains(c) { return classes.has(c); },
      toggle(c, on) { if (on) classes.add(c); else classes.delete(c); },
    },
    getAttribute(k) { return Object.prototype.hasOwnProperty.call(attrs, k) ? attrs[k] : null; },
    setAttribute(k, v) { attrs[k] = String(v); },
    removeAttribute(k) { delete attrs[k]; },
    hasAttribute(k) { return Object.prototype.hasOwnProperty.call(attrs, k); },
    addEventListener(ev, fn) { (listeners[ev] = listeners[ev] || []).push(fn); },
    click() { (listeners["click"] || []).forEach(fn => fn({ preventDefault(){}, target: this })); },
    focus() {}, select() {},
    querySelector(sel) { return opts.children && opts.children[sel] || null; },
    querySelectorAll(sel) { return opts.lists && opts.lists[sel] || []; },
    closest() { return null; },
  };
}
const btn = mkEl({ hidden: true });
const rootAttrs = { "data-theme": "dark" };
const docEvents = [];
const folioStep = mkEl();
const siteEl = mkEl({
  dataset: { default: "r0", name: "Vestigium" },
  children: {
    header: mkEl(), ".folio-step": folioStep, ".inspect-link": mkEl(),
    ".see-node": mkEl(), ".byte-help": mkEl(), ".next": mkEl(),
    ".brief-field": mkEl(), ".copy-status": mkEl(), ".map": mkEl(),
  },
  lists: {
    ".view": [mkEl({ id: "lead", children: { h1: mkEl() } }), mkEl({ id: "guide", children: { h1: mkEl() } })],
    "[data-node]": [], "[data-record]": [mkEl({ dataset: { record: "r0" } }), mkEl({ dataset: { record: "r1" } })],
    "[data-chapter]": [mkEl({ dataset: { chapter: "c0" } }), mkEl({ dataset: { chapter: "c1" } }), mkEl({ dataset: { chapter: "c2" } })],
    ".primary a": [], ".chapters a": [], "[data-caption]": [], ".branch": [], "[data-step]": [],
    ".artifact": [], "[data-brief],[data-copy]": [],
  },
});
globalThis.window = globalThis;
globalThis.location = { hash: "" };
globalThis.history = { pushState() {} };
globalThis.navigator = {};
globalThis.setTimeout = () => 0;
globalThis.clearTimeout = () => {};
globalThis.scrollTo = () => {};
globalThis.addEventListener = () => {};
globalThis.CustomEvent = function(type, init) { this.type = type; this.detail = init && init.detail; };
globalThis.document = {
  title: "Vestigium", readyState: "complete",
  documentElement: {
    style: {},
    getAttribute(k) { return rootAttrs[k] || null; },
    setAttribute(k, v) { rootAttrs[k] = String(v); },
  },
  querySelector(sel) { return sel === "[data-eco-theme-toggle]" ? btn : sel === ".site" ? siteEl : null; },
  querySelectorAll() { return []; }, getElementById() { return null; },
  addEventListener() {}, dispatchEvent(ev) { docEvents.push(ev); },
};
` + jsStr + `
assert(siteEl.classList.contains("ready"), "initSite ran on readyState=complete");
assert(btn.hidden === false && btn.textContent === "Light mode" && btn.getAttribute("aria-pressed") === "false", "initial theme btn");
btn.click();
assert(rootAttrs["data-theme"] === "light" && btn.textContent === "Dark mode" && btn.getAttribute("aria-pressed") === "true" && docEvents.length === 1 && docEvents[0].detail.theme === "light", "click 1");
btn.click();
assert(rootAttrs["data-theme"] === "dark" && btn.textContent === "Light mode" && btn.getAttribute("aria-pressed") === "false" && docEvents.length === 2 && docEvents[1].detail.theme === "dark", "click 2");
window.initSite(document, { history: false, route: "#guide/c1" });
assert(folioStep.textContent === "Step 02 of 03", "folio step");
const P = globalThis.__vestigiumSitePolicy;
assert(P.vestigium_site_boundaries_ok() === true, "boundaries");
let cap129Threw = false;
try { P.check_digest_result(BigInt(10), BigInt(10), "a".repeat(129), "a"); } catch (_) { cap129Threw = true; }
assert(cap129Threw, "cap+1 rejected cleanly");
`
	tmp := filepath.Join(t.TempDir(), "check.js")
	if err := os.WriteFile(tmp, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(gjs, tmp).CombinedOutput(); err != nil {
		t.Fatalf("gjs vestigium site.js theme toggle test failed: %v\n%s", err, out)
	}
}
