// A reply is untrusted: whatever it holds must reach the page as text. Runs the real page script on a stand-in for the DOM.
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import vm from 'node:vm';

class Element {
  constructor(tag) { this.tagName = tag.toUpperCase(); this.nodes = []; this.attributes = {}; }
  append(...nodes) { this.nodes.push(...nodes); }
  setAttribute(name, value) { this.attributes[name] = String(value); }
  set textContent(text) { this.nodes = [text]; }
  set innerHTML(_) { throw new Error('a reply must not be parsed as HTML'); }
}
const page = vm.createContext({
  crypto: webcrypto,
  document: { createElement: tag => new Element(tag), querySelector: () => new Element('div'), querySelectorAll: () => [] },
  fetch: () => new Promise(() => {}),
});
vm.runInContext(readFileSync(new URL('../web/site/app.js', import.meta.url), 'utf8'), page);

/** [tag, ...children] for an element, the string itself for text. */
const shape = node => (typeof node === 'string' ? node : [node.tagName, ...node.nodes.map(shape).filter(n => n !== '')]);
const render = md => [...page.render(md)].map(shape);

test('markup in a reply stays text, wherever it is', () => {
  const evil = '<img src=x onerror=alert(1)>';
  for (const md of [evil, `# ${evil}`, `- ${evil}`, `1. ${evil}`, `|${evil}|`, `**${evil}**`, `\`${evil}\``, `\`\`\`\n${evil}\n\`\`\``]) {
    const tags = JSON.stringify(render(md)).match(/\["[A-Z0-9]+"/g);
    assert.ok(!tags.includes('["IMG"'), md);
    assert.ok(JSON.stringify(render(md)).includes(evil), md);
  }
});

test('links and images are not followed', () => {
  assert.deepEqual(render('![x](https://evil.example/?d=1)'), [['P', '![x](https://evil.example/?d=1)']]);
});

test('the Markdown subset still works', () => {
  assert.deepEqual(render('## T\n- a **b**\n- `c`\n\ntext\n---'), [['H3', 'T'], ['UL', ['LI', 'a ', ['B', 'b']], ['LI', ['CODE', 'c']]], ['P', 'text']]);
  assert.deepEqual(render('|h|\n|---|\n|**d**|'), [['TABLE', ['TR', ['TH', 'h']], ['TR', ['TD', ['B', 'd']]]]]);
  assert.deepEqual(render('```js\na < b\n```'), [['PRE', ['CODE', 'a < b\n']]]);
  assert.equal(page.render('3. x')[0].attributes.start, '3');
});
