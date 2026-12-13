import test from "node:test";
import assert from "node:assert/strict";
import { hostMatches, canFill } from "../extension/js/match.js";

test("extension only fills https pages (or localhost) whose host matches the saved site", () => {
  assert.equal(canFill("https://github.com/login"), true);
  assert.equal(canFill("http://github.com/login"), false);
  assert.equal(canFill("http://localhost:3000/"), true);
  assert.equal(canFill("javascript:alert(1)"), false);
  assert.equal(canFill("chrome://settings"), false);
  assert.equal(hostMatches("https://github.com", "https://github.com/login"), true);
  assert.equal(hostMatches("github.com", "https://www.github.com/session"), true);
  assert.equal(hostMatches("https://github.com", "https://gist.github.com/"), true, "subdomain of the saved site");
  assert.equal(hostMatches("https://github.com", "https://github.com.evil.example/"), false, "lookalike suffix");
  assert.equal(hostMatches("https://github.com", "https://evilgithub.com/"), false, "lookalike prefix");
  assert.equal(hostMatches("https://github.com", "http://github.com/"), false, "downgrade to http");
  assert.equal(hostMatches("https://com", "https://anything.com/"), false, "single-label host never matches broadly");
  assert.equal(hostMatches("", "https://github.com/"), false);
  assert.equal(hostMatches("http://localhost:4200", "http://localhost:9000/"), true);
});
