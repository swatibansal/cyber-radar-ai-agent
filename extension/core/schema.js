// Minimal JSON Schema validator for the subset used by tool definitions and
// settings (object/properties/required/additionalProperties, string length,
// integer range, enum, arrays). Ajv cannot run in an MV3 extension because it
// compiles validators with new Function, which the extension CSP forbids.
export function validate(schema, value, at = '') {
  const errors = [];
  const fail = (msg) => errors.push(`${at || '(root)'} ${msg}`);
  if (schema.enum && !schema.enum.some((e) => e === value)) fail(`must be one of ${schema.enum.map((e) => JSON.stringify(e)).join(', ')}`);
  const type = schema.type;
  if (type === 'object') {
    if (value === null || typeof value !== 'object' || Array.isArray(value)) { fail('must be an object'); return errors; }
    for (const r of schema.required ?? []) if (!(r in value)) fail(`must have required property '${r}'`);
    if (schema.minProperties && Object.keys(value).length < schema.minProperties) fail(`must have at least ${schema.minProperties} properties`);
    for (const [k, v] of Object.entries(value)) {
      const sub = schema.properties?.[k];
      if (!sub) { if (schema.additionalProperties === false) fail(`must NOT have additional property '${k}'`); continue; }
      errors.push(...validate(sub, v, `${at}/${k}`));
    }
  } else if (type === 'string') {
    if (typeof value !== 'string') fail('must be string');
    else {
      if (schema.minLength != null && value.length < schema.minLength) fail(`must NOT have fewer than ${schema.minLength} characters`);
      if (schema.maxLength != null && value.length > schema.maxLength) fail(`must NOT have more than ${schema.maxLength} characters`);
    }
  } else if (type === 'integer' || type === 'number') {
    if (typeof value !== 'number' || !Number.isFinite(value) || (type === 'integer' && !Number.isInteger(value))) fail(`must be ${type}`);
    else {
      if (schema.minimum != null && value < schema.minimum) fail(`must be >= ${schema.minimum}`);
      if (schema.maximum != null && value > schema.maximum) fail(`must be <= ${schema.maximum}`);
    }
  } else if (type === 'boolean') {
    if (typeof value !== 'boolean') fail('must be boolean');
  } else if (type === 'array') {
    if (!Array.isArray(value)) { fail('must be array'); return errors; }
    if (schema.minItems != null && value.length < schema.minItems) fail(`must NOT have fewer than ${schema.minItems} items`);
    if (schema.uniqueItems && new Set(value.map((v) => JSON.stringify(v))).size !== value.length) fail('must NOT have duplicate items');
    value.forEach((v, i) => schema.items && errors.push(...validate(schema.items, v, `${at}/${i}`)));
  }
  return errors;
}
