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
/**
 * The second format (OS-M1), read beside the first: everything `module-manifest/2` has, and what is marked *(/3)* below. A
 * document says which it is in `format`, and a part of the second in a document of the first is refused, so a manifest
 * written for the first is read and linted as it always was. The payload type and the words' format are the same.
 */
export const MANIFEST_FORMAT_3 = "module-manifest/3" as const;
/** Every format read here, the earliest first. */
export const MANIFEST_FORMATS = [MANIFEST_FORMAT, MANIFEST_FORMAT_3] as const;
export type ManifestFormat = (typeof MANIFEST_FORMATS)[number];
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

/** Closed vocabulary of who signs an act (`ActDecl.signs`; OS-13f F7). */
export const SIGNERS = ["actor", "doer", "giver", "receiver", "host", "person", "counterparty"] as const;
export type SignerWord = (typeof SIGNERS)[number];

/** What an object may be about (§5.2): a thing, a place, work, the organisation, a seat — never a person. */
export const ABOUT = ["thing", "place", "work", "organisation", "seat"] as const;
export type About = (typeof ABOUT)[number];

/** What a view or a total may group by (§9.2 test 3: counts by procedure, place, thing, project and period) — never a person. */
export const GROUPINGS = ["nothing", "procedure", "place", "thing", "period"] as const;
/**
 * The calendar month of a total's time, where the business is *(/3, and only in a total)*. It is not one of `GROUPINGS`:
 * those each have a word in every manifest, and this one's word is asked for where a total uses it.
 */
export const MONTH = "month" as const;
/**
 * What a view or a total groups by: one of the frame's own (`GROUPINGS`), or the kind of an object a manifest in force
 * declares (OS-13, 4 of 4): a cartridge groups by its own kinds, and the format names none. Never a seat.
 */
export type Grouping = string;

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
 * The units of a `measure` *(/3)*: a quantity's, and degrees Celsius and Fahrenheit. They are no quantity's: stock is not
 * counted in degrees, and a sum of them says nothing. `measureProblem` reads a value.
 */
export const MEASURE_UNITS = [...QUANTITY_UNITS, "C", "F"] as const;
export type MeasureUnit = (typeof MEASURE_UNITS)[number];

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
/** The second format's: the same, and a `measure` *(/3)*, a reading taken off a thing or a place, which may be in degrees. */
export const FIELD_TYPES_3 = [...FIELD_TYPES, "measure"] as const;
export type FieldType = (typeof FIELD_TYPES_3)[number];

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
/** The second format's: the same, and a `measure` *(/3)*. */
export const INPUT_TYPES_3 = [...INPUT_TYPES, "measure"] as const;
export type InputType = (typeof INPUT_TYPES_3)[number];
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
  /**
   * *(/3)* In place of all three: an exchange in force that brings in, and `list`, the name of a list it brings. Each of
   * its rows is another service's id and that service's word for it. The id alone is the value, held to the input's own
   * shape; the word is shown while a person chooses, and is never written, signed or kept. It closes nothing: the person
   * may always type the id.
   */
  readonly exchange?: string;
  readonly list?: string;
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
  /**
   * The one-way joint asked of the engine first; the act then signs only the returned id. One of `ENGINE_JOINTS`: since
   * OS-13, 4 of 4 its asks are the engine's, what it sends is the ref its object's binding names, and its answer
   * fills the binding's milestone field.
   */
  readonly joint?: string;
  /** This act happens with people waiting at a counter (law 12; F12 and F23 find these flows). */
  readonly counter?: true;
  /** The frame's own (R5): drawn by the renderer's frame alone, never named in a composed screen. */
  readonly frame?: true;
  /**
   * What the act does, declared (OS-13, 3 of 4): every act of a cartridge says it here, and the core carries it
   * out with no line of code of the cartridge's; the core's own acts never do, being the frame's law.
   */
  readonly does?: DoesDecl;
}

/**
 * The closed forms an input is checked against, when given (OS-13, 3 of 4): an id from another part, with its `prefix`
 * (`eng_…`); an id the engine minted, exactly a ULID, with no prefix (OS-7id); a git commit's fingerprint; a currency's three letters; a positive amount in decimal words; words with no
 * contact or link in them; words with no link in them; one of the input's own `oneOf`.
 */
export const SHAPES = ["foreign-id", "foreign-ulid", "fingerprint", "currency", "amount", "no-contact", "no-link", "one-of"] as const;
/**
 * The second format's: the same, and two more *(/3)*. An id from another part that is a UUID: 32 lower-case hexadecimal
 * digits in groups of 8, 4, 4, 4 and 12, with hyphens between. A host's name: a name of the DNS whose last part holds a
 * letter, or an address in numbers; a telephone number is neither.
 */
export const SHAPES_3 = [...SHAPES, "foreign-uuid", "host"] as const;
export type Shape = (typeof SHAPES_3)[number];
/** The shapes that hold another part's id, so that a wrong one is refused: what a choice another service brings in is held to *(/3)*. */
export const ID_SHAPES: readonly Shape[] = ["foreign-id", "foreign-ulid", "foreign-uuid", "fingerprint"];

/** Who did it, when, under what rule, and whether one seat did both halves: the values an act gives beside its inputs. */
export const ACT_WORDS = ["now", "by", "rule", "samePerson"] as const;
export type ActWord = (typeof ACT_WORDS)[number];

/**
 * Where a field's new value comes from, read as the ledger holds it (never FEEL): an input (null when it is not given;
 * with `keep`, nothing is written when it is not given; with `else`, a path's value instead), a path through the act's
 * inputs and the refs they name (`project.client`), one of the act's own words, or none.
 */
export type SetDecl = null | { readonly input: string; readonly keep?: true; readonly else?: string } | { readonly path: string } | { readonly act: ActWord };

/** Each check refuses with its code, registered with words in a manifest in force, and a sentence for developers. */
interface Refuses {
  readonly refuse: string;
  readonly says: string;
}

/**
 * One check, in the order declared; the first that fails refuses the act. Closed, and never FEEL, so a ledger replays to
 * the same under any condition engine:
 *   · `state`: the object at the path is in one of `in` (a path that names nothing passes);
 *   · `same` and `as`: two paths name the same object or seat, where both name one;
 *   · `named`: the act's object's seat field names the seat that signs (who: named);
 *   · `input`: an input given has a `shape`;
 *   · `unique`: no object of the act's kind holds the input of that name in that field;
 *   · `work`: the work's own checks here, its rule in force and it neither done nor stopped (`moving`), or not stopped;
 *   · `samePerson`: one seat named as its own receiver, which only one seat may be, saying so (`check: same-person`);
 *   · `accepted` (OS-13, 4 of 4): the input names a milestone the engine reports accepted or approved, in the
 *     engagement of the ref input `of`. Asked by the host admitting the act, never on replay: a read leaves no entry, and
 *     the engine's answer is not in the ledger.
 */
export type CheckDecl =
  | (Refuses & { readonly state: string; readonly in: readonly string[] })
  | (Refuses & { readonly same: string; readonly as: string })
  | (Refuses & { readonly named: string })
  | (Refuses & { readonly input: string; readonly shape: Shape; readonly prefix?: string })
  | (Refuses & { readonly unique: string })
  | { readonly work: "moving" | "unstopped" }
  | { readonly samePerson: string; readonly says: { readonly HANDOFF_TO_SELF: string; readonly CHECK_SAME_PERSON: string; readonly ENTRY_SHAPE: string } }
  | (Refuses & { readonly accepted: string; readonly of: string });

/** Ruled work an act opens, under the procedure's version in force: its id, procedure and title inputs, and its thing's path. */
export interface OpensDecl {
  readonly id: string;
  readonly procedure: string;
  readonly title: string;
  readonly thing?: string;
}

/** What an act does to another object: the one at `at` (a path to its id), while it is in one of `in`. */
export interface AlsoDecl {
  readonly at: string;
  readonly in?: readonly string[];
  readonly state?: string;
  readonly sets?: Readonly<Record<string, SetDecl>>;
}

/** The core's one object an act of another manifest may make: a thing, with its name, place and when it falls due. */
export interface MakesDecl {
  readonly makes: "thing";
  readonly id: string;
  readonly sets: Readonly<Record<string, SetDecl>>;
}

export interface DoesDecl {
  /** The ruled work it opens, or the work it acts on (a path to its id), which `closes` marks done. */
  readonly work?: { readonly opens: OpensDecl } | { readonly on: string; readonly closes?: true };
  readonly checks?: readonly CheckDecl[];
  /** The fields it writes on its object, which it makes or moves to its effect's state. */
  readonly sets?: Readonly<Record<string, SetDecl>>;
  readonly also?: readonly (AlsoDecl | MakesDecl)[];
  /** With `samePerson`, the named act that answers it at once when one seat is both: done and checked by the same person. */
  readonly alone?: string;
}

/**
 * What an object does when another manifest's act is done on the object its ref `at` names, while it is in one of `in`
 * (OS-13, 3 of 4): a kept system takes its thing's check. The values read the followed act's inputs and words.
 */
export interface FollowDecl {
  readonly act: string;
  readonly at: string;
  readonly in?: readonly string[];
  readonly sets: Readonly<Record<string, SetDecl>>;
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
  /** What it does when another manifest's act is done on what it names (OS-13, 3 of 4). */
  readonly follows?: readonly FollowDecl[];
  /** What it stands for at the engine, in the engine's words (OS-13, 4 of 4). */
  readonly engine?: EngineDecl;
}

/** The formats an exchange's file is written in (OS-13, 4 of 4). */
export const EXPORT_FORMATS = ["csv", "ics"] as const;
/** The fields an iCalendar feed's rows send, which the frame writes as one all-day event each. */
export const ICS_FIELDS = ["uid", "date", "summary", "description"] as const;

/** A column of an exchange's CSV file: its header, and what of the row it writes. */
export interface ColumnDecl {
  readonly column: string;
  /** `id`, `state`, a field the rows send, or a sent ref's `id` or `title` (`client.title`). */
  readonly is: string;
}

/** What every exchange's file declares: rows, as a view's are, over an object and the fields they send. */
interface ExportRows {
  /** The file's name after the establishment's: `<name>-<file>`. */
  readonly file: string;
  readonly object: string;
  readonly fields: readonly string[];
  readonly rows: RowsDecl;
  /** It reads the engine's live status, as a live view does. */
  readonly live?: true;
}

/**
 * The file an exchange writes (OS-13, 4 of 4): rows declared as a view's are, computed by the same engine for
 * no act and no offer, and written by the frame, never drawn.
 *   · `csv`: RFC 4180, a header line and one line a row, its `columns` in order; a value that is not set is written
 *     empty, and a cell a spreadsheet would read as a formula is written as words.
 *   · `ics`: an RFC 5545 feed of all-day events, the rows sending `uid`, `date`, `summary` and `description`. The frame
 *     makes each UID the establishment's, writes a time as the day it falls on where the business is when the feed is
 *     made (a day as it is), orders the events by day and then by UID, and names the feed `calendar` (its PRODID).
 */
export type ExportDecl = ExportRows & ({ readonly as: "csv"; readonly columns: readonly ColumnDecl[] } | { readonly as: "ics"; readonly calendar: string });

/** An exchange's rows as a view's: what the engine computes them through, and what the lints check them as. */
export function viewOfExport(x: ExportDecl): ViewDecl {
  return { kind: "list", object: x.object, fields: x.fields, groupBy: "nothing", acts: [], params: [], readers: "every-seat", rows: x.rows, ...(x.live === true ? { live: true as const } : {}) };
}

/** The engine's joints an act may ask first (OS-5's one-way joints; `read_status` is a read, and no act asks it). */
export const ENGINE_JOINTS = ["draft_milestone"] as const;

/**
 * What a kind stands for at the engine (OS-13, 4 of 4). The words are the engine's, which the core keeps (d99),
 * so the core joins what the engine says to a cartridge's objects without naming one:
 *   · `engagement`: its objects are the engine's engagements, each by the label field holding its id. A row carries the
 *     engagement's live status where a request reads it (`scopeVersion`, `signoffState`), and where it is in the book
 *     (`bookUrl`); never stored.
 *   · `milestones`: its rows are the milestones of each engagement as the engine says them on the request, joined to the
 *     objects held here by the label field holding a milestone's id; `of` is the ref field naming the engagement.
 */
export type EngineDecl = { readonly engagement: string } | { readonly milestones: string; readonly of: string };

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

/**
 * One case of a computed value (OS-13): the first case whose `when` holds gives its `value`; when none holds, the value is
 * null. FEEL has no `if`, and none is added: a choice of value is a list of cases, as a derived state is.
 */
export interface ComputeCase {
  readonly when: string;
  readonly value: string;
}

/**
 * A computed field (OS-11; cases since OS-13). A value that is a bare path (`work.title`, `renewsOn`, `id`) is read as the
 * row holds it, refs followed, so a time keeps its bytes and a seat or a rule is passed on whole; any other expression is
 * FEEL, and gives plain words, a yes or no, a number or a time.
 */
export type ComputeDecl = string | readonly ComputeCase[];

/**
 * A calendar day where the business is (OS-13): the day an instant falls on, as `YYYY-MM-DD`, computed by the
 * engine in the zone the ledger holds — never a FEEL function, and never UTC's day. `at`: the zone in force at that
 * instant, for an event's day (a later change of zone moves none). `now`: the zone in force now, for a time to come.
 */
export interface DayDecl {
  /** A time field of the row, or `asOf`. */
  readonly of: string;
  readonly zone: "at" | "now";
}

/**
 * A value looked up among other kinds' rows (OS-13): the first row, in the order the kinds are named and then the ledger's,
 * whose ref field `by` names the same object as this row's field `on`; its field `take`. What work was opened for, read
 * from the side that opened it: the core's work names no cartridge's object.
 */
export interface LookDecl {
  readonly in: readonly string[];
  readonly by: string;
  readonly on: string;
  readonly take: string;
  /**
   * A quantity summed from entries (OS-13; an earlier gap in the format, for OS-7's stock): every such row's `take`, a quantity, added
   * up — one unit only, or null. Never a count of what a person did: a quantity is whole units of an item.
   */
  readonly sum?: true;
  /**
   * Further references that must match as well *(/3)*: a row found is one whose every `by` names what this row's `on` names
   * (the count of this item at this store). One or more, each once.
   */
  readonly also?: readonly MatchDecl[];
}
/** One more reference a look-up matches *(/3)*: the field of the row looked for, and the field here, or `id`. */
export interface MatchDecl {
  readonly by: string;
  readonly on: string;
}

/** Who qualifies for an offer, any of them (OS-13): a live mandate naming the act (or an act anyone may do), the owner, a role. */
export type OfferBy = "mandate" | "owner" | `role:${string}`;

/**
 * When a row offers an act (OS-13; what a host decided in code before). The tests on the viewer are the engine's own,
 * a closed few, and never FEEL: a condition reads no seat but against null (lint 14; OS-11r), so who the viewer is
 * enters only through these. Every listed test must hold:
 *   · `to`: the seat in this field is the viewer — a named act's addressee, a doer's own account (in place of a mandate);
 *   · `row`: the row is a seat — the viewer's own (`own-seat`, in place of a mandate), or another's that is not the owner's;
 *   · otherwise `by`, any of them; absent, the mandate (a role-act the live mandate names, or an act anyone may do);
 *   · `role`: the viewer holds the role this field names, or is the owner, who holds every authority;
 *   · `viewer`: the viewer is the owner, or is not;
 *   · `when`: a condition over the row, its state the row's own once derived.
 * Offers are a list, in the order they are made: the manifest is signed as canonical JSON, whose keys are sorted.
 */
export interface OfferDecl {
  readonly act: string;
  readonly when?: string;
  readonly to?: string;
  readonly role?: string;
  readonly row?: "own-seat" | "other-seat";
  readonly viewer?: readonly ("owner" | "not-owner")[];
  readonly by?: readonly OfferBy[];
}

/**
 * A view's rows as data (OS-11; every view since OS-13): which rows, in what order, what is nested and what is computed,
 * what each row offers, with conditions in the FEEL subset the rules already use. In scope: the source kind's fields (a
 * `ref` or `rule` field read through to the row it names, two hops at most; never a nest's rows), `id`, `state` (the
 * source's own; in `present` and the offers, the row's once derived), `asOf`, `origin`, the view's params, the looked-up
 * values, the days, and `parent` inside a nest. No condition and no other computed value reads a computed one: it is
 * sent, or it orders the rows. Absent `order` keeps the source's order.
 *
 *   · `of`: a union of parts, each from its own kind with its own id, state, fields and offers, ordered each by its own
 *     `order`, then put one after another, then ordered together by this `order` when it is given.
 *   · `fields`: the keys each row sends, in order (absent: the view's, or the nested object's that the source holds).
 *   · `present`: a field sent only while its condition holds.
 *   · `self`: only the viewer's own seat (the frame's `me`).
 *   · A computed value no `fields` names is sent nowhere: an order key alone.
 */
export interface RowsDecl {
  readonly from?: string;
  readonly of?: readonly RowsDecl[];
  readonly self?: true;
  readonly id?: string;
  readonly look?: Readonly<Record<string, LookDecl>>;
  readonly days?: Readonly<Record<string, DayDecl>>;
  readonly when?: string;
  readonly order?: readonly string[];
  readonly state?: readonly StateRule[];
  readonly compute?: Readonly<Record<string, ComputeDecl>>;
  readonly fields?: readonly string[];
  readonly present?: Readonly<Record<string, string>>;
  readonly nest?: Readonly<Record<string, NestDecl>>;
  readonly offers?: readonly OfferDecl[];
}

/** Nested rows, declared: drawn from another kind's rows, bound to `parent` (OS-11; with offers, unions and nests of their own since OS-13). */
export interface NestDecl extends RowsDecl {
  readonly kind: string;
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
  /** The rows as data (OS-11; every view since OS-13). */
  readonly rows?: RowsDecl;
  /** The acts offered from the view itself, not tied to a row (opening work, adding a place), each to a live mandate naming it (OS-13). */
  readonly offer?: readonly string[];
  /**
   * It reads the engine's live status on each request (OS-13, 4 of 4): every engagement it draws, or, where its
   * param names a kind bound to the engine's engagements, that one. A view that is not live reads none, and shows none.
   */
  readonly live?: true;
}

export interface TotalDecl {
  /** The object counted. */
  readonly counts: string;
  /** Counted when it entered this state. */
  readonly at: string;
  /**
   * When it entered `at` (OS-13, 2 of 4): a time field of the object counted. A row whose time is not set has
   * not, and is not counted; `period` counts by the day the time falls on where the business is, in the zone in force then.
   */
  readonly time: string;
  /** Which of the kind's rows are counted, where not every one with its time set: FEEL over the row, refs read through (lint 14). */
  readonly when?: string;
  /**
   * The ref a grouping counts by, as a path through refs, where it is not the counted object's own field of the grouping's
   * name: an incident is counted at the thing its kept system runs on (`system.thing`). `period` is always `time`'s day.
   */
  readonly keys?: Readonly<Partial<Record<Grouping, string>>>;
  /** What it may be read by, one at a time. In `/3` a kind may have a hyphen in its name, and `month` may stand here. */
  readonly by: readonly Grouping[];
  /** What each line adds up beside its count *(/3)*. */
  readonly sum?: SumDecl;
  /** The pairs of groupings it may be read by at once *(/3)*: one of the two is the month. Nothing else is ever crossed. */
  readonly together?: readonly (readonly [Grouping, Grouping])[];
}
/**
 * A sum *(/3)*. `of` is a `quantity` field, in its own unit; or a label that holds an amount in decimal words, and then `in`
 * is the label that holds its currency. A line gives one sum for each unit or currency, never added or converted across
 * them. There is no average, no share and no rate.
 */
export interface SumDecl {
  readonly of: string;
  readonly in?: string;
}

export interface RoleDecl {
  readonly acts: readonly string[];
  /**
   * The roles usually given with this one *(/3)*. It gives nothing: a page shows them and a program reads them, and the
   * person who invites still chooses each and signs the mandate.
   */
  readonly usually?: readonly string[];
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
  readonly format: ManifestFormat;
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
  /** The files its exchanges write, by the exchange's name (OS-13, 4 of 4): declared, and written by the frame. */
  readonly exports?: Readonly<Record<string, ExportDecl>>;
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
