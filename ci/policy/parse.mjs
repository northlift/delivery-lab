import fs from 'node:fs';
import MarkdownIt from 'markdown-it';
import { parseDocument } from 'yaml';

const input = fs.readFileSync(0, 'utf8');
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
