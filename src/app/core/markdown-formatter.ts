export type InlineSpan =
  | { kind: 'text'; text: string }
  | { kind: 'code'; text: string }
  | { kind: 'bold'; children: InlineSpan[] }
  | { kind: 'italic'; children: InlineSpan[] }
  | { kind: 'bold_italic'; children: InlineSpan[] }
  | { kind: 'strike'; children: InlineSpan[] }
  | { kind: 'link'; label: string; href: string }
  | { kind: 'break' };

export interface MarkdownListItem {
  spans: InlineSpan[];
  children: MarkdownListItem[];
}

export type MarkdownBlock =
  | { kind: 'heading'; level: 1 | 2 | 3 | 4; spans: InlineSpan[] }
  | { kind: 'paragraph'; spans: InlineSpan[] }
  | { kind: 'unordered_list'; items: MarkdownListItem[] }
  | { kind: 'ordered_list'; start: number; items: MarkdownListItem[] }
  | { kind: 'code_block'; language: string; code: string }
  | { kind: 'blockquote'; paragraphs: InlineSpan[][] }
  | { kind: 'table'; headers: InlineSpan[][]; rows: InlineSpan[][][] }
  | { kind: 'divider' };

const SAFE_LINK_REGEX = /^https?:\/\/[^\s<>"]+$/i;

function isWordBoundaryChar(ch: string | undefined): boolean {
  if (!ch) return true;
  return !/[a-zA-Z0-9ąćęłńóśźżĄĆĘŁŃÓŚŹŻ]/.test(ch);
}

function findClosingDelimiter(
  input: string,
  startIdx: number,
  delimiter: string,
  requireBoundary: boolean
): number {
  let idx = startIdx;
  while (idx < input.length) {
    const found = input.indexOf(delimiter, idx);
    if (found === -1) return -1;
    if (found === startIdx) {
      idx = found + 1;
      continue;
    }
    if (input[found - 1] === '\\') {
      idx = found + 1;
      continue;
    }
    const charBefore = input[found - 1];
    const charAfter = input[found + delimiter.length];
    if (charBefore === ' ' && delimiter.length === 1) {
      idx = found + 1;
      continue;
    }
    if (requireBoundary && !isWordBoundaryChar(charAfter)) {
      idx = found + 1;
      continue;
    }
    return found;
  }
  return -1;
}

export function parseInlineMarkdown(raw: string, depth = 0): InlineSpan[] {
  const input = raw.replace(/\r\n/g, '\n');
  const spans: InlineSpan[] = [];
  let buffer = '';

  const flushBuffer = (): void => {
    if (buffer.length > 0) {
      spans.push({ kind: 'text', text: buffer });
      buffer = '';
    }
  };

  let i = 0;
  while (i < input.length) {
    const ch = input[i];

    // Escaped markdown punctuation
    if (ch === '\\' && i + 1 < input.length && /[*_`~[\]()#\\>-]/.test(input[i + 1])) {
      buffer += input[i + 1];
      i += 2;
      continue;
    }

    // Explicit line break inside paragraph
    if (ch === '\n') {
      flushBuffer();
      spans.push({ kind: 'break' });
      i += 1;
      continue;
    }

    // Inline code (`code` or ``code``)
    if (ch === '`') {
      let tickCount = 0;
      while (i + tickCount < input.length && input[i + tickCount] === '`') {
        tickCount += 1;
      }
      const fence = '`'.repeat(tickCount);
      const closeIdx = input.indexOf(fence, i + tickCount);
      if (closeIdx !== -1) {
        const codeText = input.slice(i + tickCount, closeIdx).trim();
        flushBuffer();
        spans.push({ kind: 'code', text: codeText });
        i = closeIdx + tickCount;
        continue;
      }
    }

    // Link [label](https://...)
    if (ch === '[' && depth < 3) {
      const closeBracket = input.indexOf(']', i + 1);
      if (closeBracket !== -1 && input[closeBracket + 1] === '(') {
        const closeParen = input.indexOf(')', closeBracket + 2);
        if (closeParen !== -1) {
          const label = input.slice(i + 1, closeBracket).trim();
          const url = input.slice(closeBracket + 2, closeParen).trim();
          if (label && SAFE_LINK_REGEX.test(url)) {
            flushBuffer();
            spans.push({ kind: 'link', label, href: url });
            i = closeParen + 1;
            continue;
          }
        }
      }
    }

    // Bold + Italic (***text***)
    if (depth < 3 && input.startsWith('***', i) && input[i + 3] && input[i + 3] !== ' ') {
      const closeIdx = findClosingDelimiter(input, i + 3, '***', false);
      if (closeIdx !== -1) {
        flushBuffer();
        spans.push({
          kind: 'bold_italic',
          children: parseInlineMarkdown(input.slice(i + 3, closeIdx), depth + 1),
        });
        i = closeIdx + 3;
        continue;
      }
    }

    // Bold (**text** or __text__)
    if (
      depth < 3 &&
      (input.startsWith('**', i) || (input.startsWith('__', i) && isWordBoundaryChar(input[i - 1])))
    ) {
      const delim = input.slice(i, i + 2);
      const nextChar = input[i + 2];
      if (nextChar && nextChar !== ' ' && nextChar !== '\n') {
        const closeIdx = findClosingDelimiter(input, i + 2, delim, delim === '__');
        if (closeIdx !== -1) {
          flushBuffer();
          spans.push({
            kind: 'bold',
            children: parseInlineMarkdown(input.slice(i + 2, closeIdx), depth + 1),
          });
          i = closeIdx + 2;
          continue;
        }
      }
    }

    // Strikethrough (~~text~~)
    if (depth < 3 && input.startsWith('~~', i) && input[i + 2] && input[i + 2] !== ' ') {
      const closeIdx = findClosingDelimiter(input, i + 2, '~~', false);
      if (closeIdx !== -1) {
        flushBuffer();
        spans.push({
          kind: 'strike',
          children: parseInlineMarkdown(input.slice(i + 2, closeIdx), depth + 1),
        });
        i = closeIdx + 2;
        continue;
      }
    }

    // Italic (*text* or _text_ on word boundaries so station_id stays intact)
    if (
      depth < 3 &&
      ((ch === '*' && input[i + 1] !== '*') ||
        (ch === '_' && input[i + 1] !== '_' && isWordBoundaryChar(input[i - 1])))
    ) {
      const nextChar = input[i + 1];
      if (nextChar && nextChar !== ' ' && nextChar !== '\n') {
        const closeIdx = findClosingDelimiter(input, i + 1, ch, ch === '_');
        if (closeIdx !== -1 && !input.slice(i + 1, closeIdx).includes('\n')) {
          flushBuffer();
          spans.push({
            kind: 'italic',
            children: parseInlineMarkdown(input.slice(i + 1, closeIdx), depth + 1),
          });
          i = closeIdx + 1;
          continue;
        }
      }
    }

    buffer += ch;
    i += 1;
  }

  flushBuffer();
  return spans;
}

const HEADING_REGEX = /^\s{0,3}(#{1,6})\s+(.+?)\s*#*\s*$/;
const HR_REGEX = /^\s{0,3}(?:-\s*){3,}$|^\s{0,3}(?:\*\s*){3,}$|^\s{0,3}(?:_\s*){3,}$/;
const FENCE_OPEN_REGEX = /^\s{0,3}(`{3,}|~{3,})\s*([a-zA-Z0-9_+-]*)\s*$/;
const UL_ITEM_REGEX = /^(\s*)(?:[*+-]|•)\s+(.*)$/;
const OL_ITEM_REGEX = /^(\s*)(\d+)[.)]\s+(.*)$/;
const BLOCKQUOTE_REGEX = /^\s{0,3}>\s?(.*)$/;
const TABLE_SEP_REGEX = /^\s*\|?\s*:?-{2,}:?\s*(?:\|\s*:?-{2,}:?\s*)+\|?\s*$/;

function splitTableRow(line: string): string[] {
  let trimmed = line.trim();
  if (trimmed.startsWith('|')) trimmed = trimmed.slice(1);
  if (trimmed.endsWith('|')) trimmed = trimmed.slice(0, -1);

  const cells: string[] = [];
  let current = '';
  let inCode = false;

  for (let i = 0; i < trimmed.length; i++) {
    const ch = trimmed[i];
    if (ch === '\\' && trimmed[i + 1] === '|') {
      current += '|';
      i += 1;
      continue;
    }
    if (ch === '`') {
      inCode = !inCode;
      current += ch;
      continue;
    }
    if (ch === '|' && !inCode) {
      cells.push(current.trim());
      current = '';
      continue;
    }
    current += ch;
  }
  cells.push(current.trim());
  return cells;
}

function isBlockStart(lines: string[], idx: number): boolean {
  const line = lines[idx];
  if (!line || line.trim().length === 0) return true;
  if (FENCE_OPEN_REGEX.test(line)) return true;
  if (HEADING_REGEX.test(line)) return true;
  if (HR_REGEX.test(line)) return true;
  if (UL_ITEM_REGEX.test(line)) return true;
  if (OL_ITEM_REGEX.test(line)) return true;
  if (BLOCKQUOTE_REGEX.test(line)) return true;
  if (
    idx + 1 < lines.length &&
    line.includes('|') &&
    TABLE_SEP_REGEX.test(lines[idx + 1])
  ) {
    return true;
  }
  return false;
}

export function parseMarkdownBlocks(raw: string): MarkdownBlock[] {
  const normalized = raw.replace(/\r\n/g, '\n').trim();
  if (!normalized) return [];

  const lines = normalized.split('\n');
  const blocks: MarkdownBlock[] = [];
  let i = 0;

  while (i < lines.length) {
    const line = lines[i];

    // Blank line
    if (line.trim().length === 0) {
      i += 1;
      continue;
    }

    // Fenced code block
    const fenceMatch = FENCE_OPEN_REGEX.exec(line);
    if (fenceMatch) {
      const fenceMarker = fenceMatch[1];
      const fenceChar = fenceMarker[0];
      const fenceLen = fenceMarker.length;
      const language = fenceMatch[2] || '';
      const codeLines: string[] = [];
      i += 1;
      while (i < lines.length) {
        const closeCandidate = lines[i].trim();
        if (
          closeCandidate.startsWith(fenceChar.repeat(fenceLen)) &&
          closeCandidate.replaceAll(fenceChar, '').length === 0
        ) {
          i += 1;
          break;
        }
        codeLines.push(lines[i]);
        i += 1;
      }
      blocks.push({
        kind: 'code_block',
        language,
        code: codeLines.join('\n'),
      });
      continue;
    }

    // Heading (# .. ###### mapped to levels 1..4)
    const headingMatch = HEADING_REGEX.exec(line);
    if (headingMatch) {
      const rawLevel = headingMatch[1].length;
      const level = (rawLevel <= 1 ? 1 : rawLevel === 2 ? 2 : rawLevel === 3 ? 3 : 4) as
        | 1
        | 2
        | 3
        | 4;
      blocks.push({
        kind: 'heading',
        level,
        spans: parseInlineMarkdown(headingMatch[2]),
      });
      i += 1;
      continue;
    }

    // Horizontal rule
    if (HR_REGEX.test(line)) {
      blocks.push({ kind: 'divider' });
      i += 1;
      continue;
    }

    // Markdown table
    if (
      i + 1 < lines.length &&
      line.includes('|') &&
      TABLE_SEP_REGEX.test(lines[i + 1])
    ) {
      const headerCells = splitTableRow(line).map((c) => parseInlineMarkdown(c));
      i += 2;
      const bodyRows: InlineSpan[][][] = [];
      while (i < lines.length && lines[i].trim().length > 0 && lines[i].includes('|')) {
        const rowCells = splitTableRow(lines[i]);
        const normalizedRow = headerCells.map((_, colIdx) =>
          parseInlineMarkdown(rowCells[colIdx] ?? '')
        );
        bodyRows.push(normalizedRow);
        i += 1;
      }
      blocks.push({
        kind: 'table',
        headers: headerCells,
        rows: bodyRows,
      });
      continue;
    }

    // Blockquote
    if (BLOCKQUOTE_REGEX.test(line)) {
      const quoteParagraphLines: string[][] = [[]];
      while (i < lines.length) {
        const bqMatch = BLOCKQUOTE_REGEX.exec(lines[i]);
        if (!bqMatch) break;
        const content = bqMatch[1];
        if (content.trim().length === 0) {
          if (quoteParagraphLines[quoteParagraphLines.length - 1].length > 0) {
            quoteParagraphLines.push([]);
          }
        } else {
          quoteParagraphLines[quoteParagraphLines.length - 1].push(content.trim());
        }
        i += 1;
      }
      const paragraphs = quoteParagraphLines
        .filter((p) => p.length > 0)
        .map((p) => parseInlineMarkdown(p.join('\n')));
      if (paragraphs.length > 0) {
        blocks.push({ kind: 'blockquote', paragraphs });
      }
      continue;
    }

    // Unordered list (supports 1 level of nested sub-bullets + continuation lines)
    const ulStart = UL_ITEM_REGEX.exec(line);
    if (ulStart) {
      const baseIndent = ulStart[1].length;
      const items: MarkdownListItem[] = [];

      while (i < lines.length) {
        const cur = lines[i];
        if (cur.trim().length === 0) {
          // Check if next non-empty line continues the same list
          if (i + 1 < lines.length && UL_ITEM_REGEX.test(lines[i + 1])) {
            i += 1;
            continue;
          }
          break;
        }
        const m = UL_ITEM_REGEX.exec(cur);
        if (m) {
          const indent = m[1].length;
          if (indent >= baseIndent + 2 && items.length > 0) {
            items[items.length - 1].children.push({
              spans: parseInlineMarkdown(m[2].trim()),
              children: [],
            });
          } else {
            items.push({
              spans: parseInlineMarkdown(m[2].trim()),
              children: [],
            });
          }
          i += 1;
          continue;
        }
        // Continuation line indented under the active list item
        if (/^\s{2,}\S/.test(cur) && !isBlockStart(lines, i) && items.length > 0) {
          const lastItem = items[items.length - 1];
          const target =
            lastItem.children.length > 0
              ? lastItem.children[lastItem.children.length - 1]
              : lastItem;
          target.spans = [
            ...target.spans,
            { kind: 'text', text: ' ' },
            ...parseInlineMarkdown(cur.trim()),
          ];
          i += 1;
          continue;
        }
        break;
      }

      blocks.push({ kind: 'unordered_list', items });
      continue;
    }

    // Ordered list
    const olStart = OL_ITEM_REGEX.exec(line);
    if (olStart) {
      const startNum = Number.parseInt(olStart[2], 10) || 1;
      const baseIndent = olStart[1].length;
      const items: MarkdownListItem[] = [];

      while (i < lines.length) {
        const cur = lines[i];
        if (cur.trim().length === 0) {
          if (i + 1 < lines.length && OL_ITEM_REGEX.test(lines[i + 1])) {
            i += 1;
            continue;
          }
          break;
        }
        const m = OL_ITEM_REGEX.exec(cur);
        if (m) {
          items.push({
            spans: parseInlineMarkdown(m[3].trim()),
            children: [],
          });
          i += 1;
          continue;
        }
        const subUl = UL_ITEM_REGEX.exec(cur);
        if (subUl && subUl[1].length >= baseIndent + 2 && items.length > 0) {
          items[items.length - 1].children.push({
            spans: parseInlineMarkdown(subUl[2].trim()),
            children: [],
          });
          i += 1;
          continue;
        }
        if (/^\s{2,}\S/.test(cur) && !isBlockStart(lines, i) && items.length > 0) {
          const lastItem = items[items.length - 1];
          lastItem.spans = [
            ...lastItem.spans,
            { kind: 'text', text: ' ' },
            ...parseInlineMarkdown(cur.trim()),
          ];
          i += 1;
          continue;
        }
        break;
      }

      blocks.push({ kind: 'ordered_list', start: startNum, items });
      continue;
    }

    // Paragraph (collect consecutive non-block lines)
    const paraLines: string[] = [line.trimEnd()];
    i += 1;
    while (i < lines.length && !isBlockStart(lines, i)) {
      paraLines.push(lines[i].trimEnd());
      i += 1;
    }
    blocks.push({
      kind: 'paragraph',
      spans: parseInlineMarkdown(paraLines.join('\n')),
    });
  }

  return blocks;
}

function flattenSpansToText(spans: readonly InlineSpan[]): string {
  return spans
    .map((span) => {
      switch (span.kind) {
        case 'text':
        case 'code':
          return span.text;
        case 'link':
          return span.label;
        case 'break':
          return ' ';
        case 'bold':
        case 'italic':
        case 'bold_italic':
        case 'strike':
          return flattenSpansToText(span.children);
      }
    })
    .join('');
}

export function stripMarkdownForPreview(raw: string): string {
  const blocks = parseMarkdownBlocks(raw);
  if (blocks.length === 0) return raw.trim();

  return blocks
    .map((block) => {
      switch (block.kind) {
        case 'heading':
        case 'paragraph':
          return flattenSpansToText(block.spans);
        case 'unordered_list':
        case 'ordered_list':
          return block.items
            .map((it) => flattenSpansToText(it.spans))
            .join(' · ');
        case 'blockquote':
          return block.paragraphs.map((p) => flattenSpansToText(p)).join(' ');
        case 'code_block':
          return block.code.replace(/\s+/g, ' ').trim();
        case 'table':
          return block.headers.map((h) => flattenSpansToText(h)).join(' | ');
        case 'divider':
          return '';
      }
    })
    .filter((s) => s.length > 0)
    .join(' ')
    .replace(/\s+/g, ' ')
    .trim();
}
