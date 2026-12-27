/* ============================================================
 * Oracle · 轻量 Markdown 渲染器
 * 安全策略：先把整段文本做 HTML 转义，再套用受控的格式标签。
 * 不解析原始 HTML、不执行脚本、不渲染图片、不允许 javascript: 链接。
 * 仅支持报告需要的子集：标题 / 段落 / 列表 / 表格 / 引用 / 代码块 /
 * 行内代码 / 粗体 / 斜体 / 删除线 / 链接 / 分隔线。
 * ============================================================ */
(function (root) {
  'use strict';

  const ESCAPE_MAP = {
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#39;',
    '`': '&#96;',
  };

  function escapeHtml(value) {
    return String(value == null ? '' : value).replace(/[&<>"'`]/g, (ch) => ESCAPE_MAP[ch]);
  }

  /** 只允许安全协议；调用前文本已经转义，危险字符已变成实体。 */
  function safeUrl(url) {
    const value = String(url || '').trim();
    if (!value) return '';
    if (/^(https?:\/\/|mailto:)/i.test(value)) return value;
    if (value.startsWith('//')) return ''; // 拒绝协议相对地址
    if (value.startsWith('#') || value.startsWith('/') || value.startsWith('./') || value.startsWith('../')) return value;
    return '';
  }

  /** 行内格式：入参必须已经过 escapeHtml。 */
  function inline(escaped) {
    const codes = [];
    const links = [];
    let out = String(escaped);

    // 1) 行内代码先抽成占位符，避免其中的 * _ 被误当成格式。
    out = out.replace(/`([^`\n]+)`/g, (all, code) => {
      codes.push(`<code>${code}</code>`);
      return `\u0001${codes.length - 1}\u0001`;
    });

    // 2) 链接也先抽成占位符：避免格式规则改写到 href 内部。
    out = out.replace(/\[([^\]\n]+)\]\(([^)\s]+)\)/g, (all, label, url) => {
      const href = safeUrl(url);
      if (!href) return label;
      links.push(`<a href="${href}" target="_blank" rel="noreferrer noopener">${label}</a>`);
      return `\u0002${links.length - 1}\u0002`;
    });

    // 3) 粗体 / 斜体 / 删除线。
    out = out.replace(/\*\*([^*\n]+)\*\*/g, '<strong>$1</strong>');
    out = out.replace(/__([^_\n]+)__/g, '<strong>$1</strong>');
    out = out.replace(/(^|[^*])\*([^*\n]+)\*/g, '$1<em>$2</em>');
    out = out.replace(/(^|[^_\w])_([^_\n]+)_/g, '$1<em>$2</em>');
    out = out.replace(/~~([^~\n]+)~~/g, '<del>$1</del>');

    // 4) 还原链接与行内代码。
    out = out.replace(/\u0002(\d+)\u0002/g, (all, index) => links[Number(index)] || '');
    out = out.replace(/\u0001(\d+)\u0001/g, (all, index) => codes[Number(index)] || '');
    return out;
  }

  /** 目录用的纯文本（去掉行内标记）。 */
  function plainInline(raw) {
    return String(raw)
      .replace(/`([^`]*)`/g, '$1')
      .replace(/\[([^\]]*)\]\([^)]*\)/g, '$1')
      .replace(/[*_~]/g, '')
      .trim();
  }

  function splitRow(line) {
    let text = String(line).trim();
    if (text.startsWith('|')) text = text.slice(1);
    if (text.endsWith('|')) text = text.slice(0, -1);
    return text.split('|').map((cell) => cell.trim());
  }

  function isTableSeparator(line) {
    const text = String(line).trim();
    if (!text.includes('|') || !text.includes('-')) return false;
    return /^\|?[\s:|-]+\|[\s:|-]*\|?$/.test(text);
  }

  const LIST_RE = /^\s{0,3}([-*+]|\d+\.)\s+(.*)$/;
  const HEADING_RE = /^(#{1,6})\s+(.*)$/;
  const FENCE_RE = /^```(.*)$/;
  const HR_RE = /^\s{0,3}([-*_])(\s*\1){2,}\s*$/;
  const QUOTE_RE = /^\s{0,3}>\s?/;

  /** 解析为块结构，渲染与目录共用，保证标题 id 一致。 */
  function parse(markdown) {
    const lines = String(markdown == null ? '' : markdown).replace(/\r\n?/g, '\n').split('\n');
    const blocks = [];
    let headingIndex = 0;
    let i = 0;

    while (i < lines.length) {
      const line = lines[i];

      if (!line.trim()) {
        i += 1;
        continue;
      }

      const fence = line.match(FENCE_RE);
      if (fence) {
        const lang = fence[1].trim();
        const code = [];
        i += 1;
        while (i < lines.length && !/^```/.test(lines[i])) {
          code.push(lines[i]);
          i += 1;
        }
        i += 1; // 跳过结束围栏（若缺失则自然到末尾）
        blocks.push({ type: 'code', lang, text: code.join('\n') });
        continue;
      }

      const heading = line.match(HEADING_RE);
      if (heading) {
        headingIndex += 1;
        blocks.push({
          type: 'heading',
          level: heading[1].length,
          raw: heading[2].trim(),
          id: `h${headingIndex}`,
        });
        i += 1;
        continue;
      }

      if (HR_RE.test(line)) {
        blocks.push({ type: 'hr' });
        i += 1;
        continue;
      }

      if (line.includes('|') && i + 1 < lines.length && isTableSeparator(lines[i + 1])) {
        const header = splitRow(line);
        const align = splitRow(lines[i + 1]).map((cell) => {
          if (/^:-+:$/.test(cell)) return 'center';
          if (/-+:$/.test(cell)) return 'right';
          if (/^:-+/.test(cell)) return 'left';
          return '';
        });
        i += 2;
        const rows = [];
        while (i < lines.length && lines[i].trim() && lines[i].includes('|')) {
          rows.push(splitRow(lines[i]));
          i += 1;
        }
        blocks.push({ type: 'table', header, rows, align });
        continue;
      }

      if (QUOTE_RE.test(line)) {
        const quote = [];
        while (i < lines.length && QUOTE_RE.test(lines[i])) {
          quote.push(lines[i].replace(QUOTE_RE, ''));
          i += 1;
        }
        blocks.push({ type: 'quote', text: quote.join('\n') });
        continue;
      }

      const listItem = line.match(LIST_RE);
      if (listItem) {
        const ordered = /\d+\./.test(listItem[1]);
        const items = [];
        while (i < lines.length) {
          const item = lines[i].match(LIST_RE);
          if (!item) break;
          items.push(item[2]);
          i += 1;
          while (
            i < lines.length &&
            lines[i].trim() &&
            !LIST_RE.test(lines[i]) &&
            /^\s{2,}/.test(lines[i])
          ) {
            items[items.length - 1] += ` ${lines[i].trim()}`;
            i += 1;
          }
        }
        blocks.push({ type: 'list', ordered, items });
        continue;
      }

      const paragraph = [line];
      i += 1;
      while (
        i < lines.length &&
        lines[i].trim() &&
        !HEADING_RE.test(lines[i]) &&
        !FENCE_RE.test(lines[i]) &&
        !LIST_RE.test(lines[i]) &&
        !QUOTE_RE.test(lines[i]) &&
        !HR_RE.test(lines[i])
      ) {
        // 表格起始行也作为段落中断点
        if (lines[i].includes('|') && i + 1 < lines.length && isTableSeparator(lines[i + 1])) break;
        paragraph.push(lines[i]);
        i += 1;
      }
      blocks.push({ type: 'paragraph', text: paragraph.join('\n') });
    }

    return blocks;
  }

  function renderTable(block) {
    const cell = (tag, text, index) => {
      const align = block.align[index];
      const style = align ? ` style="text-align:${align}"` : '';
      return `<${tag}${style}>${inline(escapeHtml(text))}</${tag}>`;
    };
    const head = block.header.map((text, index) => cell('th', text, index)).join('');
    const body = block.rows
      .map((row) => `<tr>${row.map((text, index) => cell('td', text, index)).join('')}</tr>`)
      .join('');
    return `<table><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table>`;
  }

  function render(markdown) {
    const blocks = parse(markdown);
    const out = [];

    for (const block of blocks) {
      switch (block.type) {
        case 'heading':
          out.push(`<h${block.level} id="${block.id}">${inline(escapeHtml(block.raw))}</h${block.level}>`);
          break;
        case 'paragraph':
          out.push(`<p>${inline(escapeHtml(block.text)).replace(/\n/g, '<br>')}</p>`);
          break;
        case 'code': {
          const cls = block.lang ? ` class="language-${escapeHtml(block.lang)}"` : '';
          out.push(`<pre><code${cls}>${escapeHtml(block.text)}</code></pre>`);
          break;
        }
        case 'list': {
          const tag = block.ordered ? 'ol' : 'ul';
          const items = block.items.map((item) => `<li>${inline(escapeHtml(item))}</li>`).join('');
          out.push(`<${tag}>${items}</${tag}>`);
          break;
        }
        case 'quote':
          out.push(`<blockquote>${inline(escapeHtml(block.text)).replace(/\n/g, '<br>')}</blockquote>`);
          break;
        case 'table':
          out.push(renderTable(block));
          break;
        case 'hr':
          out.push('<hr>');
          break;
        default:
          break;
      }
    }

    return out.join('\n');
  }

  /** 提取 `##` 标题作为目录；id 与 render() 完全一致。 */
  function toc(markdown) {
    return parse(markdown)
      .filter((block) => block.type === 'heading' && block.level === 2)
      .map((block) => ({ id: block.id, text: plainInline(block.raw) }));
  }

  /** 纯文本（用于“复制摘要”等场景）。 */
  function plain(markdown) {
    return String(markdown == null ? '' : markdown)
      .replace(/```[\s\S]*?```/g, ' ')
      .replace(/^#{1,6}\s+/gm, '')
      .replace(/[*_~`>#]/g, ' ')
      .replace(/\s+/g, ' ')
      .trim();
  }

  root.MD = Object.freeze({
    version: '1.0.0',
    escapeHtml,
    render,
    inline,
    toc,
    plain,
  });
})(typeof window !== 'undefined' ? window : globalThis);
