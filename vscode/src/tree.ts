/** The "Fix next" list. */

import * as vscode from "vscode";
import type { Item } from "./report";
import type { Group } from "./view";

type Node = { group: Group } | { item: Item };

const ICONS = {
  high: new vscode.ThemeIcon("error", new vscode.ThemeColor("problemsErrorIcon.foreground")),
  medium: new vscode.ThemeIcon("warning", new vscode.ThemeColor("problemsWarningIcon.foreground")),
  low: new vscode.ThemeIcon("info", new vscode.ThemeColor("problemsInfoIcon.foreground")),
};

export class FixNext implements vscode.TreeDataProvider<Node> {
  private groups: Group[] = [];
  private readonly changed = new vscode.EventEmitter<void>();
  readonly onDidChangeTreeData = this.changed.event;

  constructor(private readonly placeOf: (item: Item) => vscode.Location | null) {}

  show(groups: Group[]): void {
    this.groups = groups;
    this.changed.fire();
  }

  getChildren(node?: Node): Node[] {
    if (!node) {
      return this.groups.map((group) => ({ group }));
    }
    return "group" in node ? node.group.items.map((item) => ({ item })) : [];
  }

  getTreeItem(node: Node): vscode.TreeItem {
    if ("group" in node) {
      const entry = new vscode.TreeItem(node.group.title, vscode.TreeItemCollapsibleState.Expanded);
      entry.description = String(node.group.items.length);
      return entry;
    }
    const { item } = node;
    const entry = new vscode.TreeItem(item.route);
    entry.description = item.message;
    entry.tooltip = `${item.route}\n${item.message}`; // a string is shown as plain text, never as Markdown
    entry.iconPath = ICONS[item.severity];
    const place = this.placeOf(item);
    if (place) {
      const options: vscode.TextDocumentShowOptions = { selection: new vscode.Range(place.range.start, place.range.start) };
      entry.command = { command: "vscode.open", title: "Open", arguments: [place.uri, options] };
    }
    return entry;
  }
}
