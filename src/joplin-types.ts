/**
 * Self-contained Joplin Plugin API types and runtime constants matching Joplin >= 2.8.
 * Keeps `dependencies: {}` (zero external runtime npm packages) while maintaining full
 * strict TypeScript checking and mockability in tests.
 */

export const SettingItemType = {
  Int: 1,
  String: 2,
  Bool: 3,
  Array: 4,
  Object: 5,
  Button: 6,
} as const;

export type SettingItemTypeValue = (typeof SettingItemType)[keyof typeof SettingItemType];

export const MenuItemLocation = {
  File: "file",
  Edit: "edit",
  View: "view",
  Note: "note",
  Tools: "tools",
  Help: "help",
  Context: "context",
  NoteListContextMenu: "noteListContextMenu",
  EditorContextMenu: "editorContextMenu",
  FolderContextMenu: "folderContextMenu",
  TagContextMenu: "tagContextMenu",
} as const;

export type MenuItemLocationValue = (typeof MenuItemLocation)[keyof typeof MenuItemLocation];

export const ToolbarButtonLocation = {
  EditorToolbar: "editorToolbar",
  NoteToolbar: "noteToolbar",
} as const;

export type ToolbarButtonLocationValue =
  (typeof ToolbarButtonLocation)[keyof typeof ToolbarButtonLocation];

export interface JoplinSettingSection {
  readonly label: string;
  readonly iconName?: string;
  readonly description?: string;
}

export interface JoplinSettingItem {
  readonly value: unknown;
  readonly type: SettingItemTypeValue;
  readonly public: boolean;
  readonly label: string;
  readonly description?: string;
  readonly section?: string;
  readonly secure?: boolean;
  readonly isEnum?: boolean;
  readonly options?: Readonly<Record<string, string>>;
  readonly advanced?: boolean;
}

export interface JoplinCommand {
  readonly name: string;
  readonly label?: string;
  readonly iconName?: string;
  readonly enabledCondition?: string;
  readonly execute: (...args: unknown[]) => Promise<unknown>;
}

export interface JoplinMenuItem {
  readonly commandName?: string;
  readonly label?: string;
  readonly accelerator?: string;
  readonly submenu?: readonly JoplinMenuItem[];
}

export interface JoplinDialogButtonSpec {
  readonly id: string;
  readonly title?: string;
}

export interface JoplinDialogResult {
  readonly id: string;
  readonly formData?: Readonly<Record<string, Readonly<Record<string, string>>>>;
}

export interface JoplinNote {
  readonly id: string;
  readonly title?: string;
  readonly body: string;
}

export interface JoplinApi {
  readonly plugins: {
    register(plugin: { readonly onStart: () => Promise<void> }): Promise<void> | void;
  };
  readonly settings: {
    registerSection(name: string, section: JoplinSettingSection): Promise<void>;
    registerSettings(settings: Readonly<Record<string, JoplinSettingItem>>): Promise<void>;
    value(key: string): Promise<unknown>;
    values?(keys: readonly string[]): Promise<Record<string, unknown>>;
    setValue?(key: string, value: unknown): Promise<void>;
  };
  readonly commands: {
    register(command: JoplinCommand): Promise<void>;
    execute(commandName: string, ...args: unknown[]): Promise<unknown>;
  };
  readonly views: {
    readonly dialogs: {
      create(id: string): Promise<string>;
      setHtml(handle: string, html: string): Promise<void>;
      setButtons(handle: string, buttons: readonly JoplinDialogButtonSpec[]): Promise<void>;
      open(handle: string): Promise<JoplinDialogResult>;
      showMessageBox(message: string): Promise<number>;
    };
    readonly menus: {
      create(
        id: string,
        label: string,
        menuItems: readonly JoplinMenuItem[],
        location?: MenuItemLocationValue,
      ): Promise<void>;
    };
    readonly toolbarButtons: {
      create(
        id: string,
        commandName: string,
        location: ToolbarButtonLocationValue,
      ): Promise<void>;
    };
  };
  readonly workspace: {
    selectedNote(): Promise<JoplinNote | null | undefined>;
  };
  readonly data: {
    get(
      path: readonly string[],
      query?: Readonly<Record<string, unknown>> | null,
    ): Promise<unknown>;
    put(
      path: readonly string[],
      query: Readonly<Record<string, unknown>> | null,
      body: Readonly<Record<string, unknown>>,
    ): Promise<unknown>;
  };
}
