// ============================================================================
// The module manifest (OS-4, OS-11 (1/2); the plan's §5.2 and the workspace
// plan's §7.1–§7.2): its names and its shape.
// ----------------------------------------------------------------------------
// One document for a module or a cartridge. It declares what the module is
// about and what may be done in it — never how anything looks (that is the
// workspace's): its objects and their fields, states and moves; its acts, each
// with its consequence, its boundary, who may do it and whether a helper may;
// its roles (bundles of acts, which are content); its views, since OS-11 with
// enough declared that a renderer that has never seen the module can draw it;
// its totals (counts, never ratios); its settings and set-up steps; and every
// word a person reads, split into one document per language, each held by its
// hash under the manifest's own.
//
// THE FORMAT'S NAMES ARE REGISTERED (OS-11 (2/2), ADR-0041): `module-manifest/2`,
// its DSSE payload type and `words/1` are in attest's registry, with prefixes
// that name no product. A new shape gets a new id there first; an id is never
// edited or given to another shape. `module-manifest/1` was read by nothing
// outside its first home and is no longer read.
//
// Words a person reads are looked up by convention, so the manifest never
// repeats a key: `act.<name>`, `act.<name>.confirm`, `input.<act>.<input>`,
// `object.<kind>`, `field.<field>`, `state.<kind>.<state>`, `role.<name>`,
// `view.<name>`, `view.<name>.empty`, `total.<name>`, `class.<class>`,
// `consequence.<class>`, `helper.<mode>`, `grouping.<grouping>`,
// `setting.<name>`, `setup.<name>`.
// ============================================================================

/** The format's id (OS-11 (1/2); registered in attest's FORMAT_REGISTRY). */
export const MANIFEST_FORMAT = "module-manifest/2" as const;
/** The DSSE payload type of a manifest signed by its publisher (registered in attest's DST registry). */
export const MANIFEST_PAYLOAD_TYPE = "application/vnd.kash.module-manifest+json" as const;
/** A words document: every string a person reads, in one language (registered in attest's FORMAT_REGISTRY). */
export const WORDS_FORMAT = "words/1" as const;

/** The classes of consequence an act declares (§4.1): what a helper may cause is read from these. */
export const CONSEQUENCES = ["read", "prepare", "routine", "reaches-out", "binds", "about-a-person"] as const;
export type Consequence = (typeof CONSEQUENCES)[number];

/** Whether a helper may do an act: carry it out, prepare it for a person, or neither. */
export const HELPER_MODES = ["does", "prepares", "no"] as const;
export type HelperMode = (typeof HELPER_MODES)[number];

/**
 * Who may do an act, when it is not a list of roles: `anyone` (any seat in a live sign-in, with no mandate: the stop,
 * raising an exception) · `named` (only the seat the object names: a hand-off's receiver, a deviation's doer) ·
 * `person` (the person's own act: taking a seat) · `host` (the host's own act: opening the ledger).
 */
export const WHO_WORDS = ["anyone", "named", "person", "host"] as const;
export type WhoWord = (typeof WHO_WORDS)[number];
export type Who = readonly string[] | WhoWord;

/** What an object may be about (§5.2): a thing, a place, work, the organisation, a seat — never a person. */
export const ABOUT = ["thing", "place", "work", "organisation", "seat"] as const;
export type About = (typeof ABOUT)[number];

/** What a view or a total may group by (§9.2 test 3: counts by procedure, place, thing, project and period) — never a person. */
export const GROUPINGS = ["nothing", "procedure", "place", "thing", "project", "period"] as const;
export type Grouping = (typeof GROUPINGS)[number];

export const VIEW_KINDS = ["list", "detail", "queue"] as const;
export type ViewKind = (typeof VIEW_KINDS)[number];

/** The languages every word is written in: English, Urdu, and Urdu in Latin letters (Roman Urdu). */
export const LANGUAGES = ["en", "ur", "ur-Latn"] as const;
export type Language = (typeof LANGUAGES)[number];

/** d43's four classes of a deviation, shown in one colour (d51). */
export const DEVIATION_CLASSES = ["error", "at-risk", "reckless", "improvement"] as const;
export type DeviationClass = (typeof DEVIATION_CLASSES)[number];

/** The closed topics a setting may file under, in the business's words — never by part (the workspace plan's §7.2). */
export const SETTING_TOPICS = ["your-business", "people-and-seats", "places-and-things", "procedures", "sign-offs", "bookings", "notices", "colours", "connections", "leaving"] as const;
export type SettingTopic = (typeof SETTING_TOPICS)[number];

/** The closed units a quantity may carry (OS-11; the plan's §3.4: quantities in an item's own unit, whole numbers). */
export const QUANTITY_UNITS = ["piece", "box", "pack", "kg", "g", "litre", "ml", "metre"] as const;
export type QuantityUnit = (typeof QUANTITY_UNITS)[number];

/**
 * The types of an object's fields. `seat` is who signed (shown by the name the person chose); `rows` nests another
 * object's rows (a work item's steps); `acts` is a mandate's scope. There is no number type: a manifest declares no
 * number on anything but its totals, which are counts, and a `quantity`, which is whole units of an item. `day` is a
 * calendar day where the business is (recorded as the instant that day ends; the zone is a setting, WS-10). `sticker`
 * is an address of this establishment's own that proves nothing alone; `link` is a page elsewhere (the engine's book).
 */
export const FIELD_TYPES = [
  "label",
  "text",
  "source",
  "role",
  "time",
  "day",
  "bool",
  "class",
  "consequence",
  "helper",
  "ref",
  "seat",
  "state",
  "rule",
  "mandate",
  "entry",
  "sticker",
  "link",
  "version",
  "step",
  "rows",
  "acts",
  "standards",
  "quantity",
] as const;
export type FieldType = (typeof FIELD_TYPES)[number];

/**
 * The types of an act's inputs. The first group is checked by one generic reader against the ledger's state;
 * `invitation`, `mandate`, `mandate-citation`, `passkey`, `basis` and `engine` are OS-3's own shapes, checked by OS-3's
 * code and named here so that a reader of the manifest knows what each act carries. OS-6 adds two of its own:
 * `helper-key` (the key the host holds for a helper, named by its did:kash) and `allowance` (the consequences and tools a
 * helper may cause), checked by the ledger's own code.
 */
export const INPUT_TYPES = [
  "label",
  "text",
  "source",
  "role",
  "time",
  "day",
  "bool",
  "class",
  "new-id",
  "id",
  "ref",
  "seat",
  "step",
  "rule",
  "mandate",
  "entry",
  "version",
  "standards",
  "quantity",
  "compiler",
  "invitation",
  "mandate",
  "mandate-citation",
  "passkey",
  "basis",
  "engine",
  "helper-key",
  "allowance",
] as const;
export type InputType = (typeof INPUT_TYPES)[number];
/** The input types the ledger's own code checks (OS-3's, and OS-6's helper): the generic reader leaves them alone. */
export const KEPT_INPUT_TYPES: readonly InputType[] = ["invitation", "mandate", "mandate-citation", "passkey", "basis", "engine", "helper-key", "allowance"];

/** Who may read a view, an object or a field: every seat, or the seats whose mandate holds an act (R13; applied since WS-10). */
export type Readers = "every-seat" | { readonly holding: string };

/**
 * Where an input's choices come from (§7.1): a view's rows, or — with `at` and no `view` — the nested rows of the row
 * the act was offered on. `when` narrows them, in the FEEL subset, over the chosen object's fields (and `you`, only
 * when choosing among seats). The chosen value is the row's id; its label is the object's subject.
 */
export interface ChooseDecl {
  readonly view?: string;
  /** A rows-typed field: of the view's object, or of the offered row's object when `view` is absent. */
  readonly at?: string;
  readonly when?: string;
}

/** A value read from where the act was offered (§7.1): the row or its parent, a field of it, or the next version. */
export interface FillsDecl {
  /** The row it is offered on, the row that row is nested in, or the row chosen for another input (`input`). */
  readonly from: "row" | "parent" | "choice";
  /** With `from: "choice"`: the input whose chosen row is read; that input declares where its choices come from. */
  readonly input?: string;
  /** The field read; absent means the row's own id. */
  readonly field?: string;
  /** Only on a `version` input: one more than the field's value. */
  readonly next?: true;
}

export interface InputDecl {
  readonly type: InputType;
  /** For `new-id`, `id` and `ref`: the kind of object the id names. */
  readonly kind?: string;
  /** For a `ref` that may name one of several kinds, told apart by the id's prefix. */
  readonly kinds?: readonly string[];
  readonly optional?: true;
  /** Present, and may be null: the person's choice of none (an improvement's credit). */
  readonly nullable?: true;
  /** Where its choices come from (OS-11). */
  readonly choose?: ChooseDecl;
  /** A closed choice (a system is a domain, a certificate or a server). */
  readonly oneOf?: readonly string[];
  /** A starting date offered, so many days from today; only on `time` and `day`. */
  readonly starts?: number;
  /** A value read from where the act was offered. */
  readonly fills?: FillsDecl;
}

export interface ReceiptBoundary {
  /** The receipt profile asked for through the engine's public API. */
  readonly receipt: string;
  /** Which side of the receipt the organisation is on. */
  readonly side: "issuer" | "counterparty";
}

export interface ActDecl {
  readonly version: number;
  /** The object the act changes. */
  readonly on: string;
  readonly inputs: Readonly<Record<string, InputDecl>>;
  /** The move it makes on the object's states, as `from -> to` (`-> to` when it makes the object). */
  readonly effect: string;
  readonly consequence: Consequence;
  readonly boundary: "inside" | ReceiptBoundary;
  readonly who: Who;
  readonly helper: HelperMode;
  /** Who signs: the parties whose signatures the act needs. */
  readonly signs: readonly string[];
  /** The rule that governs it: `procedure` — the act names the procedure's version in force. Null: under no rule. */
  readonly rule: "procedure" | null;
  /** The ledger entry it writes. */
  readonly entry: string;
  /** OS-3's note carries its words in the entry's `text`, not in its data. */
  readonly bodyText?: true;
  /** Which ref input's object carries the rule this act is done under (its `rule`-typed field). */
  readonly ruleFrom?: string;
  /** Exactly one of these two inputs is given (an exception stands on its work, or its procedure). */
  readonly exactlyOne?: readonly [string, string];
  /** The giver and the receiver may be one person, recorded as such (`check: same-person`). */
  readonly samePerson?: true;
  /** The one-way joint asked of the engine first; the act then signs only the returned id. */
  readonly joint?: string;
  /** This act happens with people waiting at a counter (law 12; F12 and F23 find these flows). */
  readonly counter?: true;
  /** The frame's own (R5): drawn by the renderer's frame alone, never named in a composed screen. */
  readonly frame?: true;
}

export interface FieldDecl {
  readonly type: FieldType;
  readonly kind?: string;
  readonly kinds?: readonly string[];
  /** Who may read this field (R13); absent means the object's readers, then every seat. Applied since WS-10. */
  readonly readers?: Readers;
}

export interface ObjectDecl {
  readonly about: About;
  /** The prefix of the object's ids (`work` for `work_<24 hex>`), when the ledger makes them. */
  readonly id?: string;
  readonly fields: Readonly<Record<string, FieldDecl>>;
  readonly states: readonly string[];
  /** The moves between states, as `from -> to` (`from -> to` for the first). */
  readonly moves: readonly string[];
  /** How long it is kept, in words. */
  readonly term: string;
  /** The field that names a row of this object to a person (its title, name or text). Required wherever a seat is shown (R6). */
  readonly subject?: string;
  /** The states that are over: drawn hollow, never red. Nothing else about a state's tone is declarable (§2.3). */
  readonly over?: readonly string[];
  /** The acts whose signatures make a state: what evidence must show before the state is ever green (R9, §2.3). */
  readonly madeBy?: Readonly<Record<string, readonly string[]>>;
  /**
   * The moment each of those acts is shown at (WS-10; OS-11r): the object's time field that carries when that act was
   * signed, so evidence holds the row's times to the signed rows' own and not to its plain fields alone.
   */
  readonly madeAt?: Readonly<Record<string, string>>;
  /** Who may read this object's rows (R13; applied where rows are computed since WS-10). */
  readonly readers?: Readers;
}

/** The slots a queue row is made of (§7.4): which fields carry who, what, since when, by when, and what it waits on. */
export interface QueueSlots {
  readonly what: string;
  readonly who?: string;
  readonly since?: string;
  readonly by?: string;
  readonly waitsOn?: string;
}

/** A state derived at read time, first match wins; rows keep their given state when none matches. */
export interface StateRule {
  readonly is: string;
  readonly when: string;
}

/** Nested rows, declared: drawn from another kind's rows, bound to `parent` (OS-11). */
export interface NestDecl {
  readonly kind: string;
  readonly when?: string;
  readonly order?: readonly string[];
  readonly state?: readonly StateRule[];
  readonly compute?: Readonly<Record<string, string>>;
}

/**
 * A view's rows as data (OS-11; OS-13 moves every view onto this): which rows, in what order, what is nested and what
 * is computed, with conditions in the FEEL subset the rules already use. In scope: the object's fields, `id`, `state`,
 * `asOf`, `origin`, the view's params, and `parent` inside a nest. Absent `order` keeps the source's order.
 */
export interface RowsDecl {
  readonly when?: string;
  readonly order?: readonly string[];
  readonly state?: readonly StateRule[];
  readonly compute?: Readonly<Record<string, string>>;
  readonly nest?: Readonly<Record<string, NestDecl>>;
}

export interface ViewDecl {
  readonly kind: ViewKind;
  readonly object: string;
  /** The object's fields the view shows, in order. */
  readonly fields: readonly string[];
  readonly groupBy: Grouping;
  /** The acts offered on each row. */
  readonly acts: readonly string[];
  /** What the view may be asked for (a detail's object id). Never a seat, an actor or a person. */
  readonly params: readonly string[];
  /** Who may read it: every seat, or seats whose mandate holds an act. */
  readonly readers: Readers;
  /** The frame's own (R5): the renderer's frame draws it; a composed screen may not name it. */
  readonly frame?: true;
  /** What a row opens: a detail view, with the param it takes; `from` names the ref field whose id is passed (default: the row's own). */
  readonly opens?: { readonly view: string; readonly with: string; readonly from?: string };
  /** The acts offered when the view is empty (a subset of its acts). */
  readonly whenEmpty?: readonly string[];
  /** The exchanges offered beside this view (a subset of the manifest's). */
  readonly exchanges?: readonly string[];
  /** For a queue view: which fields fill the queue's slots (§7.4). */
  readonly slots?: QueueSlots;
  /** The rows as data (OS-11). Declared beside the computed view until OS-13 moves it. */
  readonly rows?: RowsDecl;
}

export interface TotalDecl {
  /** The object counted. */
  readonly counts: string;
  /** Counted when it entered this state. */
  readonly at: string;
  readonly by: readonly Grouping[];
}

export interface RoleDecl {
  readonly acts: readonly string[];
}

/** A setting: a declared value changed by a declared act, shown by a declared view, under one closed topic (§7.2). */
export interface SettingDecl {
  readonly topic: SettingTopic;
  readonly act: string;
  readonly view: string;
}

/** A set-up step: the act or view that finishes it, a condition that shows it done, and what it comes after (§7.2). */
export interface SetupStepDecl {
  readonly act?: string;
  readonly view?: string;
  /** Done when this condition holds over the named view's rows (`rows` in scope, a list). */
  readonly done: { readonly view: string; readonly when: string };
  readonly after?: string;
}

/** One language's words document, held by its hash under the manifest's own (OS-11). */
export interface WordsDoc {
  readonly v: typeof WORDS_FORMAT;
  readonly lang: Language;
  readonly words: Readonly<Record<string, string>>;
}

/** The merged table the lints and a page read: each key in every language. */
export type Words = Readonly<Record<string, Readonly<Record<Language, string>>>>;

export interface Manifest {
  readonly format: typeof MANIFEST_FORMAT;
  readonly id: string;
  readonly version: number;
  readonly kind: "module" | "cartridge";
  /** The did of the key that signs it. A practice publisher's did is one anyone can derive: it stands behind nothing real. */
  readonly publisher: string;
  /** The manifests it stands on, as `id@version`. */
  readonly requires: readonly string[];
  readonly objects: Readonly<Record<string, ObjectDecl>>;
  readonly acts: Readonly<Record<string, ActDecl>>;
  readonly roles: Readonly<Record<string, RoleDecl>>;
  readonly views: Readonly<Record<string, ViewDecl>>;
  readonly totals: Readonly<Record<string, TotalDecl>>;
  /** Settings, each changed only by its declared act (§7.2). */
  readonly settings?: Readonly<Record<string, SettingDecl>>;
  /** Set-up steps, a list of what is left — never a percentage, never a bar (§7.2). */
  readonly setup?: Readonly<Record<string, SetupStepDecl>>;
  /** For a cartridge: what it reads from. */
  readonly devices?: readonly string[];
  /** For a cartridge: the formats it takes in and gives out. */
  readonly exchanges?: readonly string[];
  /**
   * Refusals by code (WS-10, 3 of 3): each code a part of this manifest's raises, with the key of its words in
   * this manifest's words documents, so a page says them in its language, signed by the publisher and never by a host.
   * Several codes may share one sentence. A code is declared by one manifest in force.
   */
  readonly refusals?: Readonly<Record<string, string>>;
  /** The hash of each language's words document (SHA-256 of its canonical bytes). */
  readonly words: Readonly<Record<Language, string>>;
}

/** True when `who` names roles (the act needs a work mandate naming it). */
export const whoIsRoles = (who: Who): who is readonly string[] => Array.isArray(who);
