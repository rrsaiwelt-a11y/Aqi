import test from 'node:test';
import assert from 'node:assert/strict';
import {
  parseInlineMarkdown,
  parseMarkdownBlocks,
  stripMarkdownForPreview,
} from './markdown-formatter';

const USER_SAMPLE_MD = `#### B. Warstwa transportowa — **mTLS**
* **Obustronne uwierzytelnianie TLS 1.3:** Wymuszenie mTLS między węzłem \`aq-gdansk-001\` a brokerem/API ingestii. Połączenie bez ważnego certyfikatu klienckiego musi być zrywane na etapie handshake'u TLS.
* **Wiązanie tożsamości:** Walidacja pola SAN/CN certyfikatu klienckiego względem \`station_id\` deklarowanego w payloadzie JSON (zapobiega podszywaniu się jednego skompromitowanego węzła pod inną stację).
* **Krótki TTL certyfikatów i unieważnianie:** Stosowanie krótkookresowych certyfikatów z automatyczną rotacją oraz aktywną listą CRL/OCSP do natychmiastowego odcięcia podejrzanego węzła.`;

test('parses mTLS heading and bullet list without leaving asterisks or hashes', () => {
  const blocks = parseMarkdownBlocks(USER_SAMPLE_MD);
  assert.equal(blocks.length, 2);

  const heading = blocks[0];
  assert.equal(heading.kind, 'heading');
  if (heading.kind === 'heading') {
    assert.equal(heading.level, 4);
    assert.deepEqual(heading.spans, [
      { kind: 'text', text: 'B. Warstwa transportowa — ' },
      { kind: 'bold', children: [{ kind: 'text', text: 'mTLS' }] },
    ]);
  }

  const list = blocks[1];
  assert.equal(list.kind, 'unordered_list');
  if (list.kind === 'unordered_list') {
    assert.equal(list.items.length, 3);
    assert.equal(list.items[0].spans[0].kind, 'bold');
    assert.ok(
      list.items[0].spans.some((s) => s.kind === 'code' && s.text === 'aq-gdansk-001')
    );
    assert.ok(
      list.items[1].spans.some((s) => s.kind === 'code' && s.text === 'station_id')
    );
  }
});

test('keeps underscores inside identifiers like station_id and pm2_5_ug_m3 intact', () => {
  const spans = parseInlineMarkdown(
    'Kolumna station_id oraz pm2_5_ug_m3 i _ważna uwaga_ w tekście.'
  );
  assert.equal(
    spans.some((s) => s.kind === 'text' && s.text.includes('station_id')),
    true
  );
  assert.equal(
    spans.some((s) => s.kind === 'text' && s.text.includes('pm2_5_ug_m3')),
    true
  );
  assert.equal(
    spans.some(
      (s) =>
        s.kind === 'italic' &&
        s.children.length === 1 &&
        s.children[0].kind === 'text' &&
        s.children[0].text === 'ważna uwaga'
    ),
    true
  );
});

test('supports nested inline code inside bold spans and rejects unsafe links', () => {
  const spans = parseInlineMarkdown(
    '**Węzeł `aq-gdansk-001`** i [GIOŚ](https://powietrze.gios.gov.pl) vs [XSS](javascript:alert(1))'
  );
  assert.equal(spans[0].kind, 'bold');
  if (spans[0].kind === 'bold') {
    assert.deepEqual(spans[0].children, [
      { kind: 'text', text: 'Węzeł ' },
      { kind: 'code', text: 'aq-gdansk-001' },
    ]);
  }
  assert.ok(spans.some((s) => s.kind === 'link' && s.href === 'https://powietrze.gios.gov.pl'));
  assert.equal(
    spans.some((s) => s.kind === 'link' && s.href.includes('javascript:')),
    false
  );
});

test('parses fenced code blocks, ordered lists, nested bullets, blockquotes, and tables', () => {
  const md = `> Uwaga SOC: weryfikacja obowiązkowa.

1. Krok pierwszy
  - Podpunkt A
2. Krok drugi

\`\`\`sql
SELECT station_code, aqi FROM measurements;
\`\`\`

| Stacja | Status |
| --- | --- |
| \`aq-ustka-001\` | **OK** |`;

  const blocks = parseMarkdownBlocks(md);
  assert.deepEqual(
    blocks.map((b) => b.kind),
    ['blockquote', 'ordered_list', 'code_block', 'table']
  );

  const ol = blocks[1];
  if (ol.kind === 'ordered_list') {
    assert.equal(ol.items.length, 2);
    assert.equal(ol.items[0].children.length, 1);
  }

  const code = blocks[2];
  if (code.kind === 'code_block') {
    assert.equal(code.language, 'sql');
    assert.equal(code.code, 'SELECT station_code, aqi FROM measurements;');
  }

  const table = blocks[3];
  if (table.kind === 'table') {
    assert.equal(table.headers.length, 2);
    assert.equal(table.rows.length, 1);
    assert.equal(table.rows[0][0][0].kind, 'code');
    assert.equal(table.rows[0][1][0].kind, 'bold');
  }
});

test('stripMarkdownForPreview removes raw markdown markers cleanly', () => {
  const plain = stripMarkdownForPreview(USER_SAMPLE_MD);
  assert.equal(plain.includes('####'), false);
  assert.equal(plain.includes('**'), false);
  assert.equal(plain.includes('`'), false);
  assert.ok(plain.includes('B. Warstwa transportowa — mTLS'));
  assert.ok(plain.includes('aq-gdansk-001'));
});
