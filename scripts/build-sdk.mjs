// Node 22.13+ maintainer task. The generated ESM runs on Node 18+.
import { readFileSync, writeFileSync } from "node:fs";
import { stripTypeScriptTypes } from "node:module";

const REGEX_PRECEDING_WORDS = new Set([
  "return",
  "case",
  "throw",
  "else",
  "do",
  "in",
  "of",
  "typeof",
  "void",
  "delete",
  "await",
  "yield",
  "new",
  "extends",
]);

function skipString(src, i) {
  const quote = src[i++];
  while (i < src.length) {
    if (src[i] === "\\") {
      i += 2;
      continue;
    }
    if (src[i] === quote) return i + 1;
    i++;
  }
  return src.length;
}

function skipTemplate(src, i) {
  i++; // opening `
  while (i < src.length) {
    if (src[i] === "\\") {
      i += 2;
      continue;
    }
    if (src[i] === "`") return i + 1;
    if (src[i] === "$" && src[i + 1] === "{") {
      i = findMatching(src, i + 1, "{", "}") + 1;
      continue;
    }
    i++;
  }
  return src.length;
}

function skipRegex(src, i) {
  i++; // opening /
  let inClass = false;
  while (i < src.length) {
    if (src[i] === "\\") {
      i += 2;
      continue;
    }
    if (src[i] === "[") inClass = true;
    else if (src[i] === "]") inClass = false;
    else if (src[i] === "/" && !inClass) {
      i++;
      while (i < src.length && /[a-zA-Z]/.test(src[i])) i++;
      return i;
    }
    i++;
  }
  return src.length;
}

function skipComment(src, i) {
  if (src[i] === "/" && src[i + 1] === "/") {
    const nl = src.indexOf("\n", i + 2);
    return nl === -1 ? src.length : nl + 1;
  }
  if (src[i] === "/" && src[i + 1] === "*") {
    const end = src.indexOf("*/", i + 2);
    return end === -1 ? src.length : end + 2;
  }
  return i;
}

function findMatching(src, openIdx, openCh, closeCh) {
  let i = openIdx + 1;
  let depth = 1;
  let prevSig = openCh;
  while (i < src.length) {
    const ch = src[i];
    if (/\s/.test(ch)) {
      i++;
      continue;
    }
    if (ch === "/" && (src[i + 1] === "/" || src[i + 1] === "*")) {
      i = skipComment(src, i);
      continue;
    }
    if (ch === "'" || ch === '"') {
      i = skipString(src, i);
      prevSig = "VAL";
      continue;
    }
    if (ch === "`") {
      i = skipTemplate(src, i);
      prevSig = "VAL";
      continue;
    }
    if (ch === "/" && prevSig !== "VAL") {
      i = skipRegex(src, i);
      prevSig = "VAL";
      continue;
    }
    if (openCh === "<" && ch === "=" && src[i + 1] === ">") {
      i += 2;
      prevSig = "=>";
      continue;
    }
    if (ch === openCh) {
      depth++;
      prevSig = ch;
      i++;
      continue;
    }
    if (ch === closeCh) {
      depth--;
      if (depth === 0) return i;
      prevSig = closeCh === ")" || closeCh === "]" ? "VAL" : closeCh;
      i++;
      continue;
    }
    if (/[A-Za-z_$]/.test(ch)) {
      let j = i + 1;
      while (j < src.length && /[A-Za-z0-9_$]/.test(src[j])) j++;
      const word = src.slice(i, j);
      prevSig = REGEX_PRECEDING_WORDS.has(word) ? "OP" : "VAL";
      i = j;
      continue;
    }
    if (/[0-9]/.test(ch)) {
      let j = i + 1;
      while (j < src.length && /[0-9_.]/.test(src[j])) j++;
      prevSig = "VAL";
      i = j;
      continue;
    }
    prevSig = ch;
    i++;
  }
  throw new Error(`Unclosed '${openCh}' at index ${openIdx}`);
}

function skipWsAndComments(src, i) {
  let jsdoc = null;
  let separatedHeader = null;
  while (i < src.length) {
    if (/\s/.test(src[i])) {
      i++;
      continue;
    }
    if (src[i] === "/" && src[i + 1] === "/") {
      i = skipComment(src, i);
      continue;
    }
    if (src[i] === "/" && src[i + 1] === "*") {
      const end = skipComment(src, i);
      const comment = src.slice(i, end);
      if (comment.startsWith("/**") && comment !== "/**/") {
        const afterWs = src.slice(end).match(/^[ \t]*\n[ \t]*\n/);
        if (afterWs && separatedHeader === null && jsdoc === null) {
          separatedHeader = comment;
        } else {
          jsdoc = comment;
        }
      }
      i = end;
      continue;
    }
    break;
  }
  return { index: i, jsdoc, separatedHeader };
}

function findTopLevel(src, start, targets) {
  let i = start;
  while (i < src.length) {
    const ch = src[i];
    if (ch === "/" && (src[i + 1] === "/" || src[i + 1] === "*")) {
      i = skipComment(src, i);
      continue;
    }
    if (ch === "'" || ch === '"') {
      i = skipString(src, i);
      continue;
    }
    if (ch === "`") {
      i = skipTemplate(src, i);
      continue;
    }
    if (ch === "=" && src[i + 1] === ">") {
      i += 2;
      continue;
    }
    if (targets.has(ch)) return i;
    if (ch === "(") i = findMatching(src, i, "(", ")") + 1;
    else if (ch === "{") i = findMatching(src, i, "{", "}") + 1;
    else if (ch === "[") i = findMatching(src, i, "[", "]") + 1;
    else if (ch === "<") i = findMatching(src, i, "<", ">") + 1;
    else i++;
  }
  return -1;
}

function inferLiteralType(expr) {
  const value = expr.trim();
  if (value.startsWith('"') || value.startsWith("'") || value.startsWith("`")) return "string";
  if (/^[+-]?(?:\d[\d_]*\.?[\d_]*|\.\d[\d_]*)$/.test(value)) return "number";
  if (value === "true" || value === "false") return "boolean";
  return "unknown";
}

function sanitizeParam(param) {
  const eqIdx = findTopLevel(param, 0, new Set(["="]));
  if (eqIdx === -1) return param;
  const lhs = param.slice(0, eqIdx).trimEnd();
  const rhs = param.slice(eqIdx + 1).trim();
  const trailing = param.slice(param.trimEnd().length);
  const colonIdx = findTopLevel(lhs, 0, new Set([":"]));
  if (colonIdx !== -1) {
    const name = lhs.slice(0, colonIdx).trimEnd();
    const typePart = lhs.slice(colonIdx);
    const optionalName = name.endsWith("?") ? name : `${name}?`;
    return `${optionalName}${typePart}${trailing}`;
  }
  const optionalName = lhs.endsWith("?") ? lhs : `${lhs}?`;
  return `${optionalName}: ${inferLiteralType(rhs)}${trailing}`;
}

function sanitizeParams(paramsText) {
  if (!paramsText.trim()) return paramsText;
  const parts = [];
  let start = 0;
  let i = 0;
  while (i < paramsText.length) {
    const ch = paramsText[i];
    if (ch === "/" && (paramsText[i + 1] === "/" || paramsText[i + 1] === "*")) {
      i = skipComment(paramsText, i);
      continue;
    }
    if (ch === "'" || ch === '"') {
      i = skipString(paramsText, i);
      continue;
    }
    if (ch === "`") {
      i = skipTemplate(paramsText, i);
      continue;
    }
    if (ch === "(") i = findMatching(paramsText, i, "(", ")") + 1;
    else if (ch === "{") i = findMatching(paramsText, i, "{", "}") + 1;
    else if (ch === "[") i = findMatching(paramsText, i, "[", "]") + 1;
    else if (ch === "<") i = findMatching(paramsText, i, "<", ">") + 1;
    else if (ch === ",") {
      parts.push(sanitizeParam(paramsText.slice(start, i)));
      start = i + 1;
      i++;
    } else {
      i++;
    }
  }
  parts.push(sanitizeParam(paramsText.slice(start)));
  return parts.join(",");
}

function findBodyBrace(src, afterCloseParen) {
  let i = afterCloseParen;
  while (i < src.length) {
    const ch = src[i];
    if (ch === "/" && (src[i + 1] === "/" || src[i + 1] === "*")) {
      i = skipComment(src, i);
      continue;
    }
    if (ch === "'" || ch === '"') {
      i = skipString(src, i);
      continue;
    }
    if (ch === "`") {
      i = skipTemplate(src, i);
      continue;
    }
    if (ch === "(") i = findMatching(src, i, "(", ")") + 1;
    else if (ch === "[") i = findMatching(src, i, "[", "]") + 1;
    else if (ch === "<") i = findMatching(src, i, "<", ">") + 1;
    else if (ch === "{") {
      const close = findMatching(src, i, "{", "}");
      const next = skipWsAndComments(src, close + 1).index;
      if (next < src.length && "{|&[)".includes(src[next])) {
        i = close + 1;
        continue;
      }
      return { open: i, close };
    } else {
      i++;
    }
  }
  throw new Error(`Missing method body after index ${afterCloseParen}`);
}

function extractClassMembers(body) {
  const members = [];
  let i = 0;
  while (i < body.length) {
    const { index, jsdoc } = skipWsAndComments(body, i);
    i = index;
    if (i >= body.length) break;
    if (body[i] === ";") {
      i++;
      continue;
    }
    const start = i;
    const pivot = findTopLevel(body, start, new Set(["(", "<", ":", "=", ";"]));
    if (pivot === -1) break;
    const prefix = body.slice(start, pivot).trim();
    const isPrivate = /^private\b/.test(prefix) || prefix.startsWith("#");

    if (body[pivot] === "(" || body[pivot] === "<") {
      const openParen =
        body[pivot] === "("
          ? pivot
          : findTopLevel(body, findMatching(body, pivot, "<", ">") + 1, new Set(["("]));
      const closeParen = findMatching(body, openParen, "(", ")");
      const { open: bodyOpen, close: bodyClose } = findBodyBrace(body, closeParen + 1);
      if (!isPrivate) {
        const header = body
          .slice(start, openParen)
          .replace(/\basync\s+/, "")
          .trimEnd();
        const params = sanitizeParams(body.slice(openParen + 1, closeParen));
        const ret = body.slice(closeParen + 1, bodyOpen).trimEnd();
        const entry = jsdoc ? `  ${jsdoc}\n  ${header}(${params})${ret};` : `  ${header}(${params})${ret};`;
        members.push(entry);
      }
      i = bodyClose + 1;
    } else {
      const semi = body[pivot] === ";" ? pivot : findTopLevel(body, pivot, new Set([";"]));
      if (semi === -1) break;
      if (!isPrivate) {
        const decl = sanitizeParam(body.slice(start, semi).trim());
        const entry = jsdoc ? `  ${jsdoc}\n  ${decl};` : `  ${decl};`;
        members.push(entry);
      }
      i = semi + 1;
    }
  }
  return members;
}

function generateDts(source) {
  const blocks = [];
  let i = 0;
  while (i < source.length) {
    const { index, jsdoc, separatedHeader } = skipWsAndComments(source, i);
    if (separatedHeader && blocks.length === 0) {
      blocks.push(separatedHeader);
    }
    i = index;
    if (i >= source.length) break;

    const rest = source.slice(i);
    if (/^export\s+interface\b/.test(rest)) {
      const brace = findTopLevel(source, i, new Set(["{"]));
      const end = findMatching(source, brace, "{", "}");
      const decl = source.slice(i, end + 1);
      blocks.push(jsdoc ? `${jsdoc}\n${decl}` : decl);
      i = end + 1;
    } else if (/^export\s+type\b/.test(rest)) {
      const semi = findTopLevel(source, i, new Set([";"]));
      const decl = source.slice(i, semi + 1);
      blocks.push(jsdoc ? `${jsdoc}\n${decl}` : decl);
      i = semi + 1;
    } else if (/^export\s+class\b/.test(rest)) {
      const brace = findTopLevel(source, i, new Set(["{"]));
      const end = findMatching(source, brace, "{", "}");
      const header = source
        .slice(i, brace)
        .trimEnd()
        .replace(/^export\s+class\b/, "export declare class");
      const members = extractClassMembers(source.slice(brace + 1, end));
      const decl = members.length ? `${header} {\n${members.join("\n")}\n}` : `${header} {}`;
      blocks.push(jsdoc ? `${jsdoc}\n${decl}` : decl);
      i = end + 1;
    } else if (/^export\s+(?:async\s+)?function\b/.test(rest)) {
      const openParen = findTopLevel(source, i, new Set(["("]));
      const closeParen = findMatching(source, openParen, "(", ")");
      const { open: bodyOpen, close: bodyClose } = findBodyBrace(source, closeParen + 1);
      const header = source
        .slice(i, openParen)
        .replace(/^export\s+(?:async\s+)?function\b/, "export declare function")
        .trimEnd();
      const params = sanitizeParams(source.slice(openParen + 1, closeParen));
      const ret = source.slice(closeParen + 1, bodyOpen).trimEnd();
      const decl = `${header}(${params})${ret};`;
      blocks.push(jsdoc ? `${jsdoc}\n${decl}` : decl);
      i = bodyClose + 1;
    } else if (/^(?:async\s+)?function\b|^(?:class|interface)\b/.test(rest)) {
      const openParen = /^(?:async\s+)?function\b/.test(rest)
        ? findTopLevel(source, i, new Set(["("]))
        : -1;
      if (openParen !== -1) {
        const closeParen = findMatching(source, openParen, "(", ")");
        i = findBodyBrace(source, closeParen + 1).close + 1;
      } else {
        const brace = findTopLevel(source, i, new Set(["{"]));
        i = findMatching(source, brace, "{", "}") + 1;
      }
    } else {
      const semi = findTopLevel(source, i, new Set([";"]));
      if (semi === -1) break;
      i = semi + 1;
    }
  }
  return "// Generated by scripts/build-sdk.mjs\n" + blocks.join("\n\n") + "\n";
}

const dir = new URL("../sdk/typescript/", import.meta.url);
const source = readFileSync(new URL("geometerdb.ts", dir), "utf8");
const js = stripTypeScriptTypes(source, { mode: "strip" })
  .replace(/[ \t]+$/gm, "")
  .replace(/\n{3,}/g, "\n\n");
writeFileSync(new URL("geometerdb.mjs", dir), "// Generated by scripts/build-sdk.mjs\n" + js);
writeFileSync(new URL("geometerdb.d.mts", dir), generateDts(source));
