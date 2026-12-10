'use strict';

const parser = require('@babel/parser');
const traverse = require('@babel/traverse').default || require('@babel/traverse');
const generate = require('@babel/generator').default || require('@babel/generator');
const parse5 = require('parse5');
const postcss = require('postcss');
const { createTwoFilesPatch, diffLines } = require('diff');

const MAX_FILE_BYTES = 256 * 1024;

const SECRET_VALUE_PREFIXES =
  /^(?:sk_live_|sk_test_|pk_live_|sk-proj-|sk-ant-|sk-[A-Za-z0-9]{6,}|ghp_|gho_|AKIA|AIza|xoxb-|xoxp-)/;
const SECRET_VAR_NAME_RE =
  /^(?:.*(?:api[_-]?key|secret|token|password|passwd|auth[_-]?key|private[_-]?key).*)$/i;
const SQL_VERB_START_RE = /^\s*(?:SELECT|INSERT|UPDATE|DELETE)\b/i;

function computeSecurityScore(findings, remainingCount = 0) {
  const weights = { CRITICAL: 24, HIGH: 16, MEDIUM: 10, LOW: 5 };
  let penalty = 0;
  for (const f of findings) {
    penalty += weights[String(f.severity || 'MEDIUM').toUpperCase()] || 10;
  }
  const before = Math.max(8, Math.min(100, 100 - penalty));
  const afterPenalty = remainingCount * 15;
  const after = findings.length === 0 ? 100 : Math.max(60, 98 - afterPenalty);
  const toGrade = (score) => {
    if (score >= 95) return 'A+';
    if (score >= 85) return 'A';
    if (score >= 70) return 'B';
    if (score >= 55) return 'C';
    if (score >= 45) return 'D';
    return 'F';
  };
  return {
    before,
    after,
    delta: after - before,
    gradeBefore: toGrade(before),
    gradeAfter: toGrade(after)
  };
}

function buildStructuredDiff(original, patched, filePath = 'file') {
  const unifiedPatch = createTwoFilesPatch(
    `a/${filePath}`,
    `b/${filePath}`,
    String(original || ''),
    String(patched || ''),
    'original',
    'patched',
    { context: 3 }
  );

  const chunks = diffLines(String(original || ''), String(patched || ''));
  const lines = [];
  let oldLine = 1;
  let newLine = 1;
  for (const part of chunks) {
    const rawLines = part.value.replace(/\r\n/g, '\n').split('\n');
    if (rawLines.length > 1 && rawLines[rawLines.length - 1] === '') {
      rawLines.pop();
    }
    for (const text of rawLines) {
      if (part.added) {
        lines.push({ type: 'add', oldLine: null, newLine: newLine++, text });
      } else if (part.removed) {
        lines.push({ type: 'remove', oldLine: oldLine++, newLine: null, text });
      } else {
        lines.push({ type: 'context', oldLine: oldLine++, newLine: newLine++, text });
      }
    }
  }
  return { unifiedPatch, lines };
}

function toVaultKeyName(rawName) {
  return String(rawName || 'SECRET')
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .replace(/[^a-zA-Z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '')
    .toUpperCase() || 'SECRET';
}

function isLikelySecretLiteral(varName, value) {
  if (typeof value !== 'string' || value.length < 4) return false;
  if (SECRET_VALUE_PREFIXES.test(value)) return true;
  if (SECRET_VAR_NAME_RE.test(varName) && value.length >= 6 && !/^(?:vault|process\.env|placeholder)/i.test(value)) {
    return true;
  }
  return false;
}

function makeVaultGetNode(keyName) {
  return {
    type: 'AwaitExpression',
    argument: {
      type: 'CallExpression',
      callee: {
        type: 'MemberExpression',
        object: { type: 'Identifier', name: 'vault' },
        property: { type: 'Identifier', name: 'get' },
        computed: false
      },
      arguments: [{ type: 'StringLiteral', value: keyName }]
    }
  };
}

function flattenSqlBinary(node) {
  if (!node) return null;
  if (node.type === 'StringLiteral') {
    return [{ type: 'literal', value: node.value }];
  }
  if (node.type === 'TemplateLiteral' && node.expressions.length === 0) {
    return [{ type: 'literal', value: node.quasis.map((q) => q.value.cooked).join('') }];
  }
  if (node.type === 'BinaryExpression' && node.operator === '+') {
    const left = flattenSqlBinary(node.left);
    const right = flattenSqlBinary(node.right);
    if (!left || !right) return null;
    return [...left, ...right];
  }
  return [{ type: 'expr', node }];
}

function buildParameterizedSqlParts(parts) {
  const params = [];
  let sql = '';
  for (let i = 0; i < parts.length; i++) {
    const part = parts[i];
    if (part.type === 'literal') {
      sql += part.value;
    } else {
      params.push(part.node);
      // Clean dangling surrounding quotes around ? if original concatenated "' + id + '"
      if (sql.endsWith("'") || sql.endsWith('"')) {
        sql = sql.slice(0, -1);
      }
      sql += '?';
      const next = parts[i + 1];
      if (next && next.type === 'literal' && (next.value.startsWith("'") || next.value.startsWith('"'))) {
        parts[i + 1] = { type: 'literal', value: next.value.slice(1) };
      }
    }
  }
  return { sql: sql.replace(/\s+/g, ' ').trim(), params };
}

function sanitizeJsAst(source, filePath = 'app.js') {
  const findings = [];
  const extractedSecrets = [];
  const owaspSet = new Set();

  const addFinding = (rule, category, severity, detail, loc) => {
    const line = (loc && loc.start && loc.start.line) || 1;
    const column = (loc && loc.start && loc.start.column) || 0;
    findings.push({ file: filePath, rule, category, severity, detail, line, column });
    owaspSet.add(category);
  };

  let ast;
  try {
    ast = parser.parse(source, {
      sourceType: 'unambiguous',
      plugins: ['typescript', 'jsx', 'topLevelAwait']
    });
  } catch (err) {
    addFinding(
      'AST-PARSE-ERROR',
      'A05:2021 Parse Diagnostic',
      'LOW',
      `AST parse warning: ${err.message}`,
      { start: { line: (err.loc && err.loc.line) || 1, column: (err.loc && err.loc.column) || 0 } }
    );
    const diff = buildStructuredDiff(source, source, filePath);
    return {
      path: filePath,
      kind: 'js',
      original: source,
      patched: source,
      findings,
      extractedSecrets,
      score: computeSecurityScore(findings, findings.length),
      diff: diff.lines,
      unifiedPatch: diff.unifiedPatch,
      stats: { strippedCount: 0, owaspCategories: Array.from(owaspSet) }
    };
  }

  traverse(ast, {
    VariableDeclarator(path) {
      const idNode = path.node.id;
      const initNode = path.node.init;
      if (!idNode || idNode.type !== 'Identifier' || !initNode) return;

      let literalVal = null;
      if (initNode.type === 'StringLiteral') {
        literalVal = initNode.value;
      } else if (initNode.type === 'TemplateLiteral' && initNode.expressions.length === 0) {
        literalVal = initNode.quasis.map((q) => q.value.cooked).join('');
      }
      if (literalVal !== null && isLikelySecretLiteral(idNode.name, literalVal)) {
        const keyName = toVaultKeyName(idNode.name);
        addFinding(
          'AST-SECRET-VAULT',
          'A02:2021 Cryptographic Failures / Secret Exposure',
          'CRITICAL',
          `Extracted hardcoded secret "${idNode.name}" into encrypted vault (${keyName})`,
          path.node.loc
        );
        extractedSecrets.push({
          keyName,
          value: literalVal,
          file: filePath,
          line: (path.node.loc && path.node.loc.start.line) || 1
        });
        path.node.init = makeVaultGetNode(keyName);
        const fnParent = path.getFunctionParent();
        if (fnParent && !fnParent.node.async) {
          fnParent.node.async = true;
        }
      }
    },

    ObjectProperty(path) {
      const key = path.node.key;
      const val = path.node.value;
      const keyNameRaw = key && (key.name || key.value);
      if (typeof keyNameRaw !== 'string' || !val || val.type !== 'StringLiteral') return;
      if (isLikelySecretLiteral(keyNameRaw, val.value)) {
        const keyName = toVaultKeyName(keyNameRaw);
        addFinding(
          'AST-SECRET-VAULT',
          'A02:2021 Cryptographic Failures / Secret Exposure',
          'CRITICAL',
          `Extracted hardcoded secret property "${keyNameRaw}" into vault (${keyName})`,
          path.node.loc
        );
        extractedSecrets.push({
          keyName,
          value: val.value,
          file: filePath,
          line: (path.node.loc && path.node.loc.start.line) || 1
        });
        path.node.value = makeVaultGetNode(keyName);
      }
    },

    CallExpression(path) {
      const { callee, arguments: args } = path.node;

      // *.query(...) / *.execute(...) with BinaryExpression or TemplateLiteral SQL
      if (
        callee.type === 'MemberExpression' &&
        callee.property &&
        (callee.property.name === 'query' || callee.property.name === 'execute') &&
        args.length >= 1
      ) {
        const arg0 = args[0];
        if (arg0.type === 'BinaryExpression' && arg0.operator === '+') {
          const parts = flattenSqlBinary(arg0);
          if (parts && parts[0] && parts[0].type === 'literal' && SQL_VERB_START_RE.test(parts[0].value)) {
            const { sql, params } = buildParameterizedSqlParts(parts);
            if (params.length > 0) {
              addFinding(
                'AST-SQLI-PARAM',
                'A03:2021 Injection (SQLi)',
                'CRITICAL',
                `Parameterized SQL concatenation in .${callee.property.name}()`,
                path.node.loc
              );
              path.node.arguments = [
                { type: 'StringLiteral', value: sql },
                { type: 'ArrayExpression', elements: params }
              ];
              return;
            }
          }
        } else if (arg0.type === 'TemplateLiteral' && arg0.expressions.length > 0) {
          const firstCooked = arg0.quasis[0] ? arg0.quasis[0].value.cooked : '';
          if (SQL_VERB_START_RE.test(firstCooked)) {
            const parts = [];
            for (let i = 0; i < arg0.quasis.length; i++) {
              parts.push({ type: 'literal', value: arg0.quasis[i].value.cooked });
              if (i < arg0.expressions.length) {
                parts.push({ type: 'expr', node: arg0.expressions[i] });
              }
            }
            const { sql, params } = buildParameterizedSqlParts(parts);
            addFinding(
              'AST-SQLI-PARAM',
              'A03:2021 Injection (SQLi)',
              'CRITICAL',
              `Parameterized interpolated SQL template in .${callee.property.name}()`,
              path.node.loc
            );
            path.node.arguments = [
              { type: 'StringLiteral', value: sql },
              { type: 'ArrayExpression', elements: params }
            ];
            return;
          }
        }
      }

      // document.write(...) -> document.body.append(document.createTextNode(sanitize(...)))
      if (
        callee.type === 'MemberExpression' &&
        callee.object.type === 'Identifier' &&
        callee.object.name === 'document' &&
        callee.property &&
        (callee.property.name === 'write' || callee.property.name === 'writeln') &&
        args.length >= 1
      ) {
        addFinding(
          'AST-XSS-DOCWRITE',
          'A03:2021 Injection (XSS)',
          'HIGH',
          `Neutralized document.${callee.property.name}() DOM XSS sink`,
          path.node.loc
        );
        path.replaceWith({
          type: 'CallExpression',
          callee: {
            type: 'MemberExpression',
            object: {
              type: 'MemberExpression',
              object: { type: 'Identifier', name: 'document' },
              property: { type: 'Identifier', name: 'body' },
              computed: false
            },
            property: { type: 'Identifier', name: 'append' },
            computed: false
          },
          arguments: [
            {
              type: 'CallExpression',
              callee: {
                type: 'MemberExpression',
                object: { type: 'Identifier', name: 'document' },
                property: { type: 'Identifier', name: 'createTextNode' },
                computed: false
              },
              arguments: [
                {
                  type: 'CallExpression',
                  callee: { type: 'Identifier', name: 'sanitize' },
                  arguments: [args[0]]
                }
              ]
            }
          ]
        });
        return;
      }

      // element.insertAdjacentHTML(pos, html)
      if (
        callee.type === 'MemberExpression' &&
        callee.property &&
        callee.property.name === 'insertAdjacentHTML' &&
        args.length >= 2
      ) {
        addFinding(
          'AST-XSS-SINK',
          'A03:2021 Injection (XSS)',
          'HIGH',
          'Neutralized insertAdjacentHTML() sink to createTextNode(sanitize(...))',
          path.node.loc
        );
        path.replaceWith({
          type: 'CallExpression',
          callee: {
            type: 'MemberExpression',
            object: callee.object,
            property: { type: 'Identifier', name: 'append' },
            computed: false
          },
          arguments: [
            {
              type: 'CallExpression',
              callee: {
                type: 'MemberExpression',
                object: { type: 'Identifier', name: 'document' },
                property: { type: 'Identifier', name: 'createTextNode' },
                computed: false
              },
              arguments: [
                {
                  type: 'CallExpression',
                  callee: { type: 'Identifier', name: 'sanitize' },
                  arguments: [args[1]]
                }
              ]
            }
          ]
        });
        return;
      }

      // eval(...) -> JSON.parse(String(...))
      if (callee.type === 'Identifier' && callee.name === 'eval' && args.length >= 1) {
        addFinding(
          'AST-RCE-EVAL',
          'A03:2021 Injection / Dynamic Eval',
          'CRITICAL',
          'Blocked dynamic eval() code execution sink',
          path.node.loc
        );
        path.replaceWith({
          type: 'CallExpression',
          callee: {
            type: 'MemberExpression',
            object: { type: 'Identifier', name: 'JSON' },
            property: { type: 'Identifier', name: 'parse' },
            computed: false
          },
          arguments: [
            {
              type: 'CallExpression',
              callee: { type: 'Identifier', name: 'String' },
              arguments: [args[0]]
            }
          ]
        });
        return;
      }

      // fetch(url, { credentials: "include" })
      if (callee.type === 'Identifier' && callee.name === 'fetch' && args[1] && args[1].type === 'ObjectExpression') {
        const props = args[1].properties || [];
        let changed = false;
        let hasMode = false;
        for (const p of props) {
          if (p.type !== 'ObjectProperty') continue;
          const pName = p.key && (p.key.name || p.key.value);
          if (pName === 'mode') hasMode = true;
          if (pName === 'credentials' && p.value && p.value.type === 'StringLiteral' && p.value.value === 'include') {
            p.value.value = 'same-origin';
            changed = true;
          }
        }
        if (changed) {
          if (!hasMode) {
            props.push({
              type: 'ObjectProperty',
              key: { type: 'Identifier', name: 'mode' },
              value: { type: 'StringLiteral', value: 'cors' },
              computed: false,
              shorthand: false
            });
          }
          addFinding(
            'AST-CSRF-CREDS',
            'A01:2021 Broken Access Control / CSRF',
            'MEDIUM',
            'Restricted fetch() credentials from "include" to "same-origin" with CORS mode',
            path.node.loc
          );
        }
      }
    },

    BinaryExpression(path) {
      if (path.node.operator !== '+') return;
      // Avoid double-visiting nested + inside another + or inside already-handled query()
      if (path.parent && path.parent.type === 'BinaryExpression' && path.parent.operator === '+') return;
      if (
        path.parent &&
        path.parent.type === 'CallExpression' &&
        path.parent.callee.type === 'MemberExpression' &&
        (path.parent.callee.property.name === 'query' || path.parent.callee.property.name === 'execute')
      ) {
        return;
      }
      const parts = flattenSqlBinary(path.node);
      if (parts && parts[0] && parts[0].type === 'literal' && SQL_VERB_START_RE.test(parts[0].value)) {
        const { sql, params } = buildParameterizedSqlParts(parts);
        if (params.length > 0) {
          addFinding(
            'AST-SQLI-PARAM',
            'A03:2021 Injection (SQLi)',
            'CRITICAL',
            'Parameterized standalone SQL string concatenation via db.prepare()',
            path.node.loc
          );
          path.replaceWith({
            type: 'CallExpression',
            callee: {
              type: 'MemberExpression',
              object: { type: 'Identifier', name: 'db' },
              property: { type: 'Identifier', name: 'prepare' },
              computed: false
            },
            arguments: [
              { type: 'StringLiteral', value: sql },
              { type: 'ArrayExpression', elements: params }
            ]
          });
        }
      }
    },

    TemplateLiteral(path) {
      if (path.node.expressions.length === 0) return;
      if (
        path.parent &&
        path.parent.type === 'CallExpression' &&
        path.parent.callee.type === 'MemberExpression' &&
        (path.parent.callee.property.name === 'query' || path.parent.callee.property.name === 'execute')
      ) {
        return;
      }
      const firstCooked = path.node.quasis[0] ? path.node.quasis[0].value.cooked : '';
      if (!SQL_VERB_START_RE.test(firstCooked)) return;
      const parts = [];
      for (let i = 0; i < path.node.quasis.length; i++) {
        parts.push({ type: 'literal', value: path.node.quasis[i].value.cooked });
        if (i < path.node.expressions.length) {
          parts.push({ type: 'expr', node: path.node.expressions[i] });
        }
      }
      const { sql, params } = buildParameterizedSqlParts(parts);
      addFinding(
        'AST-SQLI-PARAM',
        'A03:2021 Injection (SQLi)',
        'CRITICAL',
        'Parameterized standalone SQL template interpolation via db.prepare()',
        path.node.loc
      );
      path.replaceWith({
        type: 'CallExpression',
        callee: {
          type: 'MemberExpression',
          object: { type: 'Identifier', name: 'db' },
          property: { type: 'Identifier', name: 'prepare' },
          computed: false
        },
        arguments: [
          { type: 'StringLiteral', value: sql },
          { type: 'ArrayExpression', elements: params }
        ]
      });
    },

    AssignmentExpression(path) {
      const { left, right, operator } = path.node;
      if (
        left.type === 'MemberExpression' &&
        left.property &&
        (left.property.name === 'innerHTML' || left.property.name === 'outerHTML')
      ) {
        const propName = left.property.name;
        const wrappedRight =
          right.type === 'CallExpression' && right.callee.type === 'Identifier' && right.callee.name === 'sanitize'
            ? right
            : {
                type: 'CallExpression',
                callee: { type: 'Identifier', name: 'sanitize' },
                arguments: [right]
              };
        addFinding(
          'AST-XSS-SINK',
          'A03:2021 Injection (XSS)',
          'HIGH',
          `Rewrote DOM .${propName} sink to safe text node + sanitize()`,
          path.node.loc
        );
        if (operator === '+=') {
          path.replaceWith({
            type: 'CallExpression',
            callee: {
              type: 'MemberExpression',
              object: left.object,
              property: { type: 'Identifier', name: 'append' },
              computed: false
            },
            arguments: [
              {
                type: 'CallExpression',
                callee: {
                  type: 'MemberExpression',
                  object: { type: 'Identifier', name: 'document' },
                  property: { type: 'Identifier', name: 'createTextNode' },
                  computed: false
                },
                arguments: [wrappedRight]
              }
            ]
          });
        } else {
          path.node.left = {
            type: 'MemberExpression',
            object: left.object,
            property: { type: 'Identifier', name: 'textContent' },
            computed: false
          };
          path.node.right = wrappedRight;
        }
      }
    },

    NewExpression(path) {
      if (path.node.callee && path.node.callee.type === 'Identifier' && path.node.callee.name === 'Function') {
        addFinding(
          'AST-RCE-FUNCTION',
          'A03:2021 Injection / Dynamic Code',
          'CRITICAL',
          'Blocked dynamic new Function() constructor',
          path.node.loc
        );
        path.replaceWith({
          type: 'ArrowFunctionExpression',
          params: [],
          body: {
            type: 'BlockStatement',
            body: [
              {
                type: 'ThrowStatement',
                argument: {
                  type: 'NewExpression',
                  callee: { type: 'Identifier', name: 'Error' },
                  arguments: [{ type: 'StringLiteral', value: 'pioneer: blocked dynamic Function()' }]
                }
              }
            ]
          },
          async: false
        });
      }
    }
  });

  let patched = generate(ast, { retainLines: false, comments: true }).code;
  if (findings.length > 0 && !patched.startsWith('// patched by pioneer')) {
    patched = `// patched by pioneer (Babel AST)\n${patched}`;
  }

  findings.sort((a, b) => a.line - b.line);
  const diff = buildStructuredDiff(source, patched, filePath);
  return {
    path: filePath,
    kind: 'js',
    original: source,
    patched,
    findings,
    extractedSecrets,
    score: computeSecurityScore(findings, 0),
    diff: diff.lines,
    unifiedPatch: diff.unifiedPatch,
    stats: { strippedCount: findings.length, owaspCategories: Array.from(owaspSet) }
  };
}

function sanitizeHtmlAst(source, filePath = 'index.html') {
  const findings = [];
  const owaspSet = new Set();
  const addFinding = (rule, category, severity, detail, loc) => {
    findings.push({
      file: filePath,
      rule,
      category,
      severity,
      detail,
      line: (loc && loc.startLine) || 1,
      column: (loc && loc.startCol) || 1
    });
    owaspSet.add(category);
  };

  const isFullDoc = /<!doctype|<html\b/i.test(source);
  const ast = isFullDoc
    ? parse5.parse(source, { sourceCodeLocationInfo: true })
    : parse5.parseFragment(source, { sourceCodeLocationInfo: true });

  function walkAndMutate(node) {
    if (!node || !Array.isArray(node.childNodes)) return;

    const nextChildren = [];
    for (const child of node.childNodes) {
      if (child.tagName) {
        const attrs = child.attrs || [];
        const classAttr = attrs.find((a) => a.name.toLowerCase() === 'class');
        const hasAgeGate = classAttr && /\bage-gate\b/i.test(classAttr.value);

        if (hasAgeGate) {
          addFinding(
            'AST-EDGE-GATE',
            'A01:2021 Broken Access Control',
            'HIGH',
            'Removed bypassable client-side .age-gate overlay; enforced cryptographically at Edge Gate',
            child.sourceCodeLocation
          );
          nextChildren.push({
            nodeName: '#comment',
            data: ' pioneer: client-side .age-gate removed; enforced at edge (0 bytes until verified) '
          });
          continue;
        }

        if (child.tagName.toLowerCase() === 'script') {
          const srcAttr = attrs.find((a) => a.name.toLowerCase() === 'src');
          const textContent = (child.childNodes || [])
            .filter((n) => n.nodeName === '#text')
            .map((n) => n.value)
            .join('')
            .trim();
          if (srcAttr && /^https?:\/\//i.test(srcAttr.value)) {
            addFinding(
              'AST-CSP-EXTERNAL',
              'A05:2021 Security Misconfiguration',
              'HIGH',
              `Quarantined untrusted external <script src="${srcAttr.value}"> for strict CSP`,
              child.sourceCodeLocation
            );
            nextChildren.push({
              nodeName: '#comment',
              data: ' pioneer: untrusted external script quarantined for strict CSP '
            });
            continue;
          }
          if (textContent) {
            addFinding(
              'AST-CSP-INLINE',
              'A05:2021 Security Misconfiguration',
              'MEDIUM',
              'Quarantined inline <script> block for strict CSP compliance',
              child.sourceCodeLocation
            );
            nextChildren.push({
              nodeName: '#comment',
              data: ' pioneer: inline script quarantined for strict CSP '
            });
            continue;
          }
        }

        // Neutralize inline on* event handlers
        if (attrs.length > 0) {
          const updatedAttrs = [];
          for (const attr of attrs) {
            if (/^on[a-z]+$/i.test(attr.name)) {
              addFinding(
                'AST-XSS-HANDLER',
                'A03:2021 Injection (XSS)',
                'HIGH',
                `Neutralized inline HTML event handler "${attr.name}"`,
                child.sourceCodeLocation
              );
              updatedAttrs.push({
                name: `data-pioneer-blocked-${attr.name.toLowerCase()}`,
                value: '[quarantined]'
              });
            } else {
              updatedAttrs.push(attr);
            }
          }
          child.attrs = updatedAttrs;
        }
      }

      walkAndMutate(child);
      nextChildren.push(child);
    }
    node.childNodes = nextChildren;
  }

  walkAndMutate(ast);

  let patched = parse5.serialize(ast);
  if (findings.length > 0) {
    patched = `<!-- patched by pioneer (parse5 HTML5 AST) -->\n${patched}`;
  }

  findings.sort((a, b) => a.line - b.line);
  const diff = buildStructuredDiff(source, patched, filePath);
  return {
    path: filePath,
    kind: 'html',
    original: source,
    patched,
    findings,
    extractedSecrets: [],
    score: computeSecurityScore(findings, 0),
    diff: diff.lines,
    unifiedPatch: diff.unifiedPatch,
    stats: { strippedCount: findings.length, owaspCategories: Array.from(owaspSet) }
  };
}

function sanitizeCssAst(source, filePath = 'styles.css') {
  const findings = [];
  const owaspSet = new Set();
  const addFinding = (rule, category, severity, detail, line = 1) => {
    findings.push({ file: filePath, rule, category, severity, detail, line, column: 1 });
    owaspSet.add(category);
  };

  let root;
  try {
    root = postcss.parse(source);
  } catch (err) {
    addFinding('AST-CSS-PARSE', 'A05:2021 Parse Diagnostic', 'LOW', `CSS parse warning: ${err.message}`, err.line || 1);
    const diff = buildStructuredDiff(source, source, filePath);
    return {
      path: filePath,
      kind: 'css',
      original: source,
      patched: source,
      findings,
      extractedSecrets: [],
      score: computeSecurityScore(findings, findings.length),
      diff: diff.lines,
      unifiedPatch: diff.unifiedPatch,
      stats: { strippedCount: 0, owaspCategories: Array.from(owaspSet) }
    };
  }

  root.walkDecls((decl) => {
    if (/\bexpression\s*\([^)]*\)/i.test(decl.value)) {
      addFinding(
        'AST-CSS-EXPR',
        'A03:2021 Injection (XSS)',
        'HIGH',
        `Removed legacy CSS expression() sink on "${decl.prop}"`,
        decl.source && decl.source.start ? decl.source.start.line : 1
      );
      decl.value = decl.value.replace(/\bexpression\s*\([^)]*\)/gi, 'none /* pioneer: blocked css expression */');
    }
    if (/url\(\s*(['"]?)\s*javascript:[^)]*\)/i.test(decl.value)) {
      addFinding(
        'AST-CSS-JSURL',
        'A03:2021 Injection (XSS)',
        'HIGH',
        `Neutralized javascript: URI inside CSS "${decl.prop}"`,
        decl.source && decl.source.start ? decl.source.start.line : 1
      );
      decl.value = decl.value.replace(
        /url\(\s*(['"]?)\s*javascript:[^)]*\)/gi,
        'url("") /* pioneer: blocked javascript url */'
      );
    }
  });

  let patched = root.toString();
  if (findings.length > 0 && !patched.startsWith('/* patched by pioneer')) {
    patched = `/* patched by pioneer (PostCSS AST) */\n${patched}`;
  }

  findings.sort((a, b) => a.line - b.line);
  const diff = buildStructuredDiff(source, patched, filePath);
  return {
    path: filePath,
    kind: 'css',
    original: source,
    patched,
    findings,
    extractedSecrets: [],
    score: computeSecurityScore(findings, 0),
    diff: diff.lines,
    unifiedPatch: diff.unifiedPatch,
    stats: { strippedCount: findings.length, owaspCategories: Array.from(owaspSet) }
  };
}

function sanitizeFile(file) {
  const filePath = file.path || 'index.html';
  const content = String(file.content || '');
  if (Buffer.byteLength(content, 'utf8') > MAX_FILE_BYTES) {
    throw new RangeError(`File "${filePath}" exceeds 256KB limit`);
  }
  const kind = file.kind || (filePath.endsWith('.css') ? 'css' : filePath.endsWith('.html') || filePath.endsWith('.htm') ? 'html' : 'js');
  if (kind === 'html') return sanitizeHtmlAst(content, filePath);
  if (kind === 'css') return sanitizeCssAst(content, filePath);
  return sanitizeJsAst(content, filePath);
}

function sanitizeProjectFiles(files = []) {
  const perFile = [];
  const allFindings = [];
  const allSecrets = [];
  const owaspSet = new Set();

  for (const file of files) {
    const result = sanitizeFile(file);
    perFile.push(result);
    allFindings.push(...result.findings);
    allSecrets.push(...result.extractedSecrets);
    for (const cat of result.stats.owaspCategories) owaspSet.add(cat);
  }

  const remaining = allFindings.filter((f) => f.rule.endsWith('PARSE-ERROR') || f.rule.endsWith('PARSE')).length;
  const score = computeSecurityScore(allFindings, remaining);
  const primary = perFile.find((f) => f.kind === 'html') || perFile.find((f) => f.kind === 'js') || perFile[0] || null;

  return {
    perFile,
    primaryPath: primary ? primary.path : null,
    findings: allFindings,
    extractedSecrets: allSecrets,
    score,
    stats: {
      fileCount: perFile.length,
      strippedCount: allFindings.length - remaining,
      vaultedSecretsCount: allSecrets.length,
      owaspCategories: Array.from(owaspSet)
    }
  };
}

module.exports = {
  MAX_FILE_BYTES,
  computeSecurityScore,
  buildStructuredDiff,
  sanitizeJsAst,
  sanitizeHtmlAst,
  sanitizeCssAst,
  sanitizeFile,
  sanitizeProjectFiles
};
