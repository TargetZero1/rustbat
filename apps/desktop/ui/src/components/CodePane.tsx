import { useEffect, useRef } from "react";
import { EditorState } from "@codemirror/state";
import { EditorView, lineNumbers, keymap } from "@codemirror/view";
import { json } from "@codemirror/lang-json";
import {
  HighlightStyle,
  syntaxHighlighting,
  foldGutter,
  foldKeymap,
} from "@codemirror/language";
import { search, searchKeymap } from "@codemirror/search";
import { MergeView } from "@codemirror/merge";
import { tags } from "@lezer/highlight";

function buildTheme(dark: boolean) {
  const highlight = HighlightStyle.define(
    dark
      ? [
          { tag: tags.propertyName, color: "#5eead4" },
          { tag: tags.string, color: "#93c5fd" },
          { tag: tags.number, color: "#fbbf24" },
          { tag: tags.bool, color: "#c4b5fd" },
          { tag: tags.null, color: "#94a3b8" },
          { tag: tags.punctuation, color: "#64748b" },
        ]
      : [
          { tag: tags.propertyName, color: "#0f766e" },
          { tag: tags.string, color: "#1d4ed8" },
          { tag: tags.number, color: "#b45309" },
          { tag: tags.bool, color: "#6d28d9" },
          { tag: tags.null, color: "#64748b" },
          { tag: tags.punctuation, color: "#94a3b8" },
        ]
  );

  const editorTheme = EditorView.theme(
    {
      "&": {
        backgroundColor: "var(--bg-canvas)",
        color: "var(--ink-primary)",
        height: "100%",
        fontFamily: '"JetBrains Mono", "Cascadia Mono", ui-monospace, Consolas, monospace',
        fontSize: "12px",
      },
      ".cm-scroller": { overflow: "auto", lineHeight: "1.5" },
      ".cm-content": { caretColor: "var(--accent)", padding: "8px 0" },
      ".cm-gutters": {
        backgroundColor: "var(--bg-rail)",
        color: "var(--ink-muted)",
        borderRight: "1px solid var(--border)",
        minWidth: "36px",
      },
      ".cm-activeLineGutter, .cm-activeLine": {
        backgroundColor: "var(--bg-hover)",
      },
      ".cm-selectionBackground, ::selection": {
        backgroundColor: "var(--accent-dim) !important",
      },
      ".cm-panels": {
        backgroundColor: "var(--bg-surface)",
        color: "var(--ink-primary)",
        borderBottom: "1px solid var(--border)",
      },
      ".cm-textfield": {
        backgroundColor: "var(--bg-input)",
        color: "var(--ink-primary)",
        border: "1px solid var(--border-strong)",
      },
    },
    { dark }
  );

  return [editorTheme, syntaxHighlighting(highlight)];
}

export function formatMaybeJson(raw: string): { text: string; isJson: boolean } {
  const trimmed = raw.trim();
  if (
    (trimmed.startsWith("{") && trimmed.endsWith("}")) ||
    (trimmed.startsWith("[") && trimmed.endsWith("]"))
  ) {
    try {
      return { text: JSON.stringify(JSON.parse(trimmed), null, 2), isJson: true };
    } catch {
      return { text: raw, isJson: false };
    }
  }
  return { text: raw, isJson: false };
}

interface CodePaneProps {
  value: string;
  dark: boolean;
  readOnly?: boolean;
  onChange?: (next: string) => void;
}

export function CodePane({ value, dark, readOnly = true, onChange }: CodePaneProps) {
  const hostRef = useRef<HTMLDivElement | null>(null);
  const viewRef = useRef<EditorView | null>(null);
  const onChangeRef = useRef(onChange);
  onChangeRef.current = onChange;

  const formatted = readOnly ? formatMaybeJson(value) : { text: value, isJson: value.trim().startsWith("{") || value.trim().startsWith("[") };
  const isJson = formatted.isJson;
  const targetText = formatted.text;

  // Mount editor once per (dark, readOnly, isJson) so typing in editable mode never destroys focus/cursor/undo.
  useEffect(() => {
    if (!hostRef.current) return;

    const extensions = [
      lineNumbers(),
      foldGutter(),
      search({ top: true }),
      keymap.of([...searchKeymap, ...foldKeymap]),
      EditorView.lineWrapping,
      EditorState.readOnly.of(readOnly),
      ...buildTheme(dark),
    ];
    if (isJson) {
      extensions.push(json());
    }
    if (!readOnly) {
      extensions.push(
        EditorView.updateListener.of((u) => {
          if (u.docChanged && onChangeRef.current) {
            onChangeRef.current(u.state.doc.toString());
          }
        })
      );
    }

    const view = new EditorView({
      state: EditorState.create({ doc: targetText, extensions }),
      parent: hostRef.current,
    });
    viewRef.current = view;

    return () => {
      view.destroy();
      viewRef.current = null;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [dark, readOnly, isJson]);

  // Sync external value changes without destroying EditorView when text differs.
  useEffect(() => {
    const view = viewRef.current;
    if (!view) return;
    const current = view.state.doc.toString();
    if (current !== targetText) {
      view.dispatch({
        changes: { from: 0, to: current.length, insert: targetText },
      });
    }
  }, [targetText]);

  return <div ref={hostRef} className="cm-container selectable" />;
}

interface DiffPaneProps {
  left: string;
  right: string;
  dark: boolean;
}

export function DiffPane({ left, right, dark }: DiffPaneProps) {
  const hostRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!hostRef.current) return;
    const a = formatMaybeJson(left);
    const b = formatMaybeJson(right);
    const common = [
      lineNumbers(),
      EditorView.lineWrapping,
      EditorState.readOnly.of(true),
      ...buildTheme(dark),
      ...(a.isJson || b.isJson ? [json()] : []),
    ];

    const merge = new MergeView({
      a: { doc: a.text, extensions: common },
      b: { doc: b.text, extensions: common },
      parent: hostRef.current,
      collapseUnchanged: { margin: 3, minSize: 5 },
    });

    return () => {
      merge.destroy();
    };
  }, [left, right, dark]);

  return <div ref={hostRef} className="cm-container selectable" />;
}
