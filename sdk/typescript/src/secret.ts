/**
 * A secret shown once by the server stays readable but out of JSON, `Object.keys` and logs.
 * `util.inspect` (also with `showHidden`, which the `%o` format sets) prints a copy without it:
 * the copy has the same prototype and every own property but the secret.
 */

const INSPECT_CUSTOM = Symbol.for("nodejs.util.inspect.custom");

type Inspector = (value: unknown, options?: object) => string;

/** Every secret name hidden on an object, so the one inspect hook drops all of them. */
const hiddenNames = new WeakMap<object, Set<string>>();

function copyWithout(value: object, names: ReadonlySet<string>): object {
  const descriptors = Object.getOwnPropertyDescriptors(value) as Record<
    string | symbol,
    PropertyDescriptor
  >;
  for (const name of names) delete descriptors[name];
  delete descriptors[INSPECT_CUSTOM];
  return Object.create(Object.getPrototypeOf(value), descriptors) as object;
}

export function withHiddenSecret<T extends object, K extends string>(
  value: T,
  name: K,
  secret: string | undefined,
): T & { readonly [P in K]?: string } {
  if (secret !== undefined) {
    Object.defineProperty(value, name, { value: secret, enumerable: false, writable: false });
    const names = hiddenNames.get(value) ?? new Set<string>();
    names.add(name);
    hiddenNames.set(value, names);
    // A hook set before is either this one, which reads `names` when it runs and so drops this
    // secret too, or a `withMaskedUrls` view, which builds its copy from the enumerable fields
    // and so has the secret out of it already.
    if (Object.hasOwn(value, INSPECT_CUSTOM)) return value as T & { readonly [P in K]?: string };
    const inspectWithout = (_depth: number, options: object, inspect?: Inspector): string => {
      const copy = copyWithout(value, names);
      return inspect === undefined ? JSON.stringify(copy) : inspect(copy, options);
    };
    Object.defineProperty(value, INSPECT_CUSTOM, { value: inspectWithout, enumerable: false });
  }
  return value as T & { readonly [P in K]?: string };
}

const MASK = "***";
const TOKEN_PARAMETER = /(sandfort_preview_token=)[^&#\s]*/g;

/** `text` with the token masked in the `sandfort_preview_token` parameter and in any raw or encoded form. */
export function maskToken(text: string, token: string): string {
  let masked = text.replace(TOKEN_PARAMETER, `$1${MASK}`);
  if (token === "") return masked;
  const forms = new Set([
    token,
    encodeURIComponent(token),
    encodeURI(token),
    new URLSearchParams({ t: token }).toString().slice(2),
  ]);
  for (const form of forms) masked = masked.split(form).join(MASK);
  return masked;
}

/**
 * Keeps `value[field]` readable but masks the token in it for `JSON.stringify` and `util.inspect`
 * (`console.log`). Both views are built from a masked copy, so the real url stays on the object.
 */
export function withMaskedUrls<T extends object>(
  value: T,
  fields: readonly (keyof T & string)[],
  token: string,
): T {
  const maskedCopy = (): Record<string, unknown> => {
    const copy = { ...value } as Record<string, unknown>;
    for (const field of fields) {
      const original = copy[field];
      if (typeof original === "string") copy[field] = maskToken(original, token);
    }
    return copy;
  };
  const inspectMasked = (_depth: number, options: object, inspect?: Inspector): string =>
    inspect === undefined ? JSON.stringify(maskedCopy()) : inspect(maskedCopy(), options);
  Object.defineProperty(value, "toJSON", { value: maskedCopy, enumerable: false });
  Object.defineProperty(value, INSPECT_CUSTOM, { value: inspectMasked, enumerable: false });
  return value;
}
