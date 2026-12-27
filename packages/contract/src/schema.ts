/**
 * Declarative schema descriptors for the edgecap contract.
 *
 * These descriptors carry the static type of the value they describe and
 * the bounds the compiler/checker need. They deliberately contain no
 * validator or dispatch logic: generated code owns runtime validation.
 *
 * Descriptors are branded with a module-private non-enumerable symbol,
 * registered by identity in a module-private WeakSet, and validated
 * recursively wherever they are consumed. A structurally forged object
 * such as `{ kind: "str" }` (no `max`) and a spread clone of a genuine
 * descriptor (`{ ...s.str({ max: 32 }) }`, which copies enumerable
 * properties but is not the registered object) are both rejected, so a
 * mutable clone cannot lose its `max` after construction. Deliberate
 * forgery via casts is a checker safe-mode concern, like any unsafe cast.
 */

const schemaBrand: unique symbol = Symbol("edgecap.schema");

export type SchemaKind =
  | "str"
  | "int"
  | "num"
  | "bool"
  | "enum"
  | "arr"
  | "obj"
  | "opt"
  | "file";

export interface Schema<
  T = unknown,
  Optional extends boolean = false,
  Kind extends SchemaKind = SchemaKind,
> {
  readonly [schemaBrand]: true;
  readonly kind: Kind;
  readonly max?: number;
  readonly min?: number;
  readonly values?: readonly string[];
  readonly item?: Schema<unknown, boolean>;
  readonly shape?: Readonly<Record<string, Schema<unknown, boolean>>>;
  readonly inner?: Schema<unknown, boolean>;
  readonly types?: readonly ImageMimeType[];
  /** Phantom carrier for the described value type. Never set at runtime. */
  readonly _type?: T;
  /** Phantom carrier distinguishing `s.opt(...)` fields. Never set. */
  readonly _optional?: Optional;
}

export type AnySchema = Schema<unknown, boolean, SchemaKind>;

export type Infer<S> = S extends Schema<infer T, boolean, SchemaKind> ? T : never;

export type ImageMimeType =
  | "image/avif"
  | "image/gif"
  | "image/jpeg"
  | "image/png"
  | "image/webp";

/** Hard v1 media ceiling from the R5.1 acceptance criteria: 256 KiB. */
export const MAX_FILE_BYTES = 256 * 1024;

export interface FileInput<Mime extends ImageMimeType = ImageMimeType> {
  readonly name: string;
  readonly type: Mime;
  readonly size: number;
  readonly bytes: Uint8Array;
}

type Shape = Record<string, AnySchema>;

type RequiredKeys<Sh extends Shape> = {
  [K in keyof Sh]: Sh[K] extends Schema<unknown, true> ? never : K;
}[keyof Sh];

type OptionalKeys<Sh extends Shape> = {
  [K in keyof Sh]: Sh[K] extends Schema<unknown, true> ? K : never;
}[keyof Sh];

type Flatten<T> = { [K in keyof T]: T[K] };

/**
 * Empty shape infers `Record<string, never>`, not `{}`: `{}` accepts
 * `{ ok: true }` structurally, so an `s.obj({})` output/input would
 * typecheck a body the validators/client (also `Record<string,
 * never>`) reject. Non-empty shapes flatten required/optional keys.
 */
export type InferShape<Sh extends Shape> = [keyof Sh] extends [never]
  ? Record<string, never>
  : Flatten<
      { [K in RequiredKeys<Sh>]: Infer<Sh[K]> } &
      { [K in OptionalKeys<Sh>]?: Exclude<Infer<Sh[K]>, undefined> }
    >;

/** Identity registry of descriptors actually created by `s.*`. */
const createdSchemas = new WeakSet<object>();

const IMAGE_MIME_TYPES: ReadonlySet<string> = new Set<ImageMimeType>([
  "image/avif",
  "image/gif",
  "image/jpeg",
  "image/png",
  "image/webp",
]);

function assertBound(name: string, value: number, integer: boolean, nonNegative: boolean): void {
  if (!Number.isFinite(value) || (nonNegative && value < 0) || (integer && !Number.isInteger(value))) {
    throw new RangeError(
      `s.${name} bound must be a ${nonNegative ? "non-negative " : ""}${integer ? "integer" : "finite number"}, got ${value}`,
    );
  }
}

function assertMinMax(
  name: string,
  min: number | undefined,
  max: number | undefined,
  integer: boolean,
  nonNegative: boolean,
): void {
  if (min !== undefined) assertBound(name, min, integer, nonNegative);
  if (max !== undefined) assertBound(name, max, integer, nonNegative);
  if (min !== undefined && max !== undefined && min > max) {
    throw new RangeError(`s.${name} min (${min}) must not exceed max (${max})`);
  }
}

/**
 * Deep structural validation of a schema descriptor tree: brand
 * membership, known kind, required bounds per kind, and recursive
 * item/shape/inner validity. Used by every `s.*` combinator and by
 * `route(...)` for input/output, so forged or mutated descriptors fail
 * closed at construction time.
 */
export function assertValidSchema(value: unknown, path = "schema"): asserts value is AnySchema {
  if (typeof value !== "object" || value === null) {
    throw new TypeError(`${path} must be a schema descriptor built with s.*`);
  }
  const schema = value as Partial<AnySchema> & Record<symbol, unknown>;
  if (schema[schemaBrand] !== true || !createdSchemas.has(value)) {
    throw new TypeError(
      `${path} must be a schema descriptor built with s.* (forged or spread-cloned descriptor rejected)`,
    );
  }
  switch (schema.kind) {
    case "str":
    case "arr": {
      if (schema.max === undefined) {
        throw new TypeError(`${path} s.${schema.kind} descriptor is missing required max`);
      }
      assertMinMax(schema.kind, schema.min, schema.max, true, true);
      if (schema.kind === "arr") assertValidSchema(schema.item, `${path}.item`);
      return;
    }
    case "int":
      assertMinMax("int", schema.min, schema.max, true, false);
      return;
    case "num":
      assertMinMax("num", schema.min, schema.max, false, false);
      return;
    case "bool":
      return;
    case "enum": {
      const values = schema.values;
      if (
        !Array.isArray(values) ||
        values.length === 0 ||
        values.some((entry) => typeof entry !== "string" || entry.length === 0) ||
        new Set(values).size !== values.length
      ) {
        throw new TypeError(`${path} s.enum descriptor requires unique non-empty values`);
      }
      return;
    }
    case "obj": {
      if (typeof schema.shape !== "object" || schema.shape === null) {
        throw new TypeError(`${path} s.obj descriptor is missing its shape`);
      }
      for (const [key, entry] of Object.entries(schema.shape)) {
        assertValidSchema(entry, `${path}.${key}`);
      }
      return;
    }
    case "opt": {
      assertValidSchema(schema.inner, `${path}.inner`);
      if ((schema.inner as AnySchema).kind === "opt") {
        throw new TypeError(`${path} s.opt cannot wrap another s.opt`);
      }
      return;
    }
    case "file": {
      if (schema.max === undefined) {
        throw new TypeError(`${path} s.file descriptor is missing required max`);
      }
      assertBound("file", schema.max, true, true);
      if (schema.max === 0 || schema.max > MAX_FILE_BYTES) {
        throw new RangeError(`${path} s.file max must be between 1 and ${MAX_FILE_BYTES} bytes (256 KiB v1 media cap), got ${schema.max}`);
      }
      const types = schema.types;
      if (
        !Array.isArray(types) ||
        types.length === 0 ||
        types.some((type) => !IMAGE_MIME_TYPES.has(type)) ||
        new Set(types).size !== types.length
      ) {
        throw new TypeError(`${path} s.file descriptor requires unique image MIME types (no PDF/SVG in v1)`);
      }
      return;
    }
    default:
      throw new TypeError(`${path} has unknown schema kind: ${String(schema.kind)}`);
  }
}

function descriptor<T, Optional extends boolean = false, Kind extends SchemaKind = SchemaKind>(
  fields: Omit<Schema<T, Optional, Kind>, "_type" | "_optional" | typeof schemaBrand>,
): Schema<T, Optional, Kind> {
  const created = { ...fields };
  Object.defineProperty(created, schemaBrand, { value: true, enumerable: false });
  createdSchemas.add(created);
  return Object.freeze(created) as Schema<T, Optional, Kind>;
}

/**
 * The schema builder. Bounded kinds (`str`, `arr`, `file`) require an
 * explicit `max` at compile time; there is no unbounded variant.
 */
export const s = {
  str(options: { readonly max: number; readonly min?: number }): Schema<string, false, "str"> {
    assertMinMax("str", options.min, options.max, true, true);
    return descriptor<string, false, "str">({
      kind: "str",
      max: options.max,
      ...(options.min === undefined ? {} : { min: options.min }),
    });
  },

  int(options: { readonly min?: number; readonly max?: number } = {}): Schema<number, false, "int"> {
    assertMinMax("int", options.min, options.max, true, false);
    return descriptor<number, false, "int">({
      kind: "int",
      ...(options.min === undefined ? {} : { min: options.min }),
      ...(options.max === undefined ? {} : { max: options.max }),
    });
  },

  num(options: { readonly min?: number; readonly max?: number } = {}): Schema<number, false, "num"> {
    assertMinMax("num", options.min, options.max, false, false);
    return descriptor<number, false, "num">({
      kind: "num",
      ...(options.min === undefined ? {} : { min: options.min }),
      ...(options.max === undefined ? {} : { max: options.max }),
    });
  },

  bool(): Schema<boolean, false, "bool"> {
    return descriptor<boolean, false, "bool">({ kind: "bool" });
  },

  enum<const Values extends readonly [string, ...string[]]>(
    values: Values,
  ): Schema<Values[number], false, "enum"> {
    if (values.length === 0 || values.some((value) => value.length === 0)) {
      throw new RangeError("s.enum requires at least one non-empty value");
    }
    if (new Set(values).size !== values.length) {
      throw new RangeError("s.enum values must be unique");
    }
    return descriptor<Values[number], false, "enum">({
      kind: "enum",
      values: Object.freeze([...values]),
    });
  },

  arr<Item extends AnySchema>(
    item: Item,
    options: { readonly max: number; readonly min?: number },
  ): Schema<readonly Infer<Item>[], false, "arr"> {
    assertValidSchema(item, "s.arr item");
    assertMinMax("arr", options.min, options.max, true, true);
    return descriptor<readonly Infer<Item>[], false, "arr">({
      kind: "arr",
      item,
      max: options.max,
      ...(options.min === undefined ? {} : { min: options.min }),
    });
  },

  obj<Sh extends Shape>(shape: Sh): Schema<InferShape<Sh>, false, "obj"> {
    for (const [key, value] of Object.entries(shape)) {
      assertValidSchema(value, `s.obj.${key}`);
    }
    return descriptor<InferShape<Sh>, false, "obj">({
      kind: "obj",
      shape: Object.freeze({ ...shape }),
    });
  },

  opt<Inner extends Schema<unknown, false>>(
    inner: Inner,
  ): Schema<Infer<Inner> | undefined, true, "opt"> {
    assertValidSchema(inner, "s.opt inner");
    if (inner.kind === "opt") {
      throw new TypeError("s.opt cannot wrap another s.opt");
    }
    return descriptor<Infer<Inner> | undefined, true, "opt">({ kind: "opt", inner });
  },

  file<const Types extends readonly ImageMimeType[] = readonly ImageMimeType[]>(
    options: { readonly max: number; readonly types?: Types },
  ): Schema<FileInput<Types[number]>, false, "file"> {
    assertBound("file", options.max, true, true);
    if (options.max === 0 || options.max > MAX_FILE_BYTES) {
      throw new RangeError(
        `s.file max must be between 1 and ${MAX_FILE_BYTES} bytes (256 KiB v1 media cap), got ${options.max}`,
      );
    }
    const types = options.types ?? [...IMAGE_MIME_TYPES];
    if (types.length === 0 || types.some((type) => !IMAGE_MIME_TYPES.has(type))) {
      throw new RangeError("s.file types must be a non-empty list of image MIME types (no PDF/SVG in v1)");
    }
    if (new Set(types).size !== types.length) {
      throw new RangeError("s.file types must be unique");
    }
    return descriptor<FileInput<Types[number]>, false, "file">({
      kind: "file",
      max: options.max,
      types: Object.freeze([...types]) as readonly ImageMimeType[],
    });
  },
} as const;
