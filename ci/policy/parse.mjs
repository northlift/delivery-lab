import fs from 'node:fs';
import MarkdownIt from 'markdown-it';
import { parseDocument } from 'yaml';

const input = fs.readFileSync(0, 'utf8');

function mediaTagAttributes(tag) {
  const opening = /^<(?:picture|source|img)\b/i.exec(tag);
  if (!opening) return [];
  const attrs = [];
  let i = opening[0].length;
  while (i < tag.length) {
    while (i < tag.length && /[\s/]/.test(tag[i])) i++;
    if (i >= tag.length || tag[i] === '>') break;
    const nameStart = i;
    while (i < tag.length && !/[\s=/>]/.test(tag[i])) i++;
    const name = tag.slice(nameStart, i).toLowerCase();
    if (!name) { i++; continue; }
    while (i < tag.length && /\s/.test(tag[i])) i++;
    let value = null;
    if (tag[i] === '=') {
      i++;
      while (i < tag.length && /\s/.test(tag[i])) i++;
      if (tag[i] === '"' || tag[i] === "'") {
        const quote = tag[i++];
        const start = i;
        while (i < tag.length && tag[i] !== quote) i++;
        value = tag.slice(start, i);
        if (tag[i] === quote) i++;
      } else {
        const start = i;
        while (i < tag.length && !/[\s>]/.test(tag[i])) i++;
        value = tag.slice(start, i);
      }
    }
    if (name === 'src' || name === 'srcset') attrs.push([name, value ?? '']);
  }
  return attrs;
}

function srcsetUrls(value) {
  const urls = [];
  let i = 0;
  while (i < value.length) {
    while (i < value.length && /[\s,]/.test(value[i])) i++;
    if (i >= value.length) break;
    const start = i;
    while (i < value.length && !/\s/.test(value[i])) i++;
    const token = value.slice(start, i);
    if (token.endsWith(',')) {
      const url = token.replace(/,+$/, '');
      if (url) urls.push(url);
      continue;
    }
    if (token) urls.push(token);
    let depth = 0;
    while (i < value.length) {
      const ch = value[i++];
      if (ch === '(') depth++;
      else if (ch === ')' && depth) depth--;
      else if (ch === ',' && depth === 0) break;
    }
  }
  return urls;
}

function htmlMediaLinks(text) {
  const media = new MarkdownIt({html: true});
  const fragments = [];
  for (const token of media.parse(text, {})) {
    if (token.type === 'html_block') fragments.push(token.content);
    if (token.type === 'inline') {
      for (const child of token.children ?? []) {
        if (child.type === 'html_inline') fragments.push(child.content);
      }
    }
  }
  const links = [];
  const mediaPattern = /<!--[\s\S]*?(?:-->|$)|<(?:picture|source|img)\b(?:"[^"]*"|'[^']*'|[^>"'])*>/gi;
  for (const fragment of fragments) {
    for (const match of fragment.matchAll(mediaPattern)) {
      if (match[0].startsWith('<!--')) continue;
      for (const [name, value] of mediaTagAttributes(match[0])) {
        if (name === 'srcset') {
          for (const url of srcsetUrls(value)) links.push(url);
        } else {
          const url = value.trim();
          if (url) links.push(url);
        }
      }
    }
  }
  return links;
}
if (process.argv[2] === 'yaml') {
  const doc = parseDocument(input, {uniqueKeys: true, strict: true});
  if (doc.errors.length || doc.warnings.length) process.exit(1);
  process.stdout.write(JSON.stringify(doc.toJS({maxAliasCount: 50})));
} else if (process.argv[2] === 'markdown-impact') {
  const tokens = new MarkdownIt({html: true}).parse(input, {});
  const executable = new Set(['fence', 'code_block', 'code_inline', 'html_block', 'html_inline']);
  const fingerprint = [];
  for (const token of tokens.flatMap(t => t.children ?? [t])) {
    if (executable.has(token.type)) fingerprint.push([token.type, token.info, token.content]);
  }
  process.stdout.write(JSON.stringify(fingerprint));
} else if (process.argv[2] === 'markdown') {
  const md = new MarkdownIt({html: false});
  const links = [], headings = [], slugs = new Map();
  const tokens = md.parse(input, {});
  links.push(...htmlMediaLinks(input));
  for (let i = 0; i < tokens.length; i++) {
    const token = tokens[i];
    if (token.type !== 'inline') continue;
    for (const child of token.children) {
      const link = child.attrGet('href') ?? child.attrGet('src');
      if (link !== null) links.push(link);
    }
    if (tokens[i - 1]?.type === 'heading_open') {
      const title = token.children.map(c => c.type === 'image' ? c.content : c.content || '').join('');
      const slug = title.toLowerCase().trim().replace(/[^\p{L}\p{N} _-]/gu, '').replace(/ /g, '-');
      const n = slugs.get(slug) ?? 0;
      slugs.set(slug, n + 1);
      headings.push(n ? slug + '-' + n : slug);
    }
  }
  process.stdout.write(JSON.stringify({ links, headings }));
} else process.exit(2);
