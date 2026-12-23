export const caseCatalogId = "deviceops:jarvis.cases.readonly.v1";

const schemaDialect = "https://json-schema.org/draft/2020-12/schema";
const bind = value => ({ type: "object", properties: { "@path": { const: value } },
  required: ["@path"], additionalProperties: false });
const components = {
  CaseStack: {
    type: "object", properties: { component: { const: "CaseStack" }, children: { const: ["suggestions"] } },
    required: ["component", "children"], allowedParents: ["Surface"], allowedChildren: ["CaseSuggestions"],
  },
  CaseSuggestions: {
    type: "object", properties: { component: { const: "CaseSuggestions" }, cards: bind("/cards"), notice: bind("/notice") },
    required: ["component", "cards", "notice"], allowedParents: ["CaseStack"],
  },
};

export const caseSpecification = {
  $schema: schemaDialect, $id: caseCatalogId, catalogId: caseCatalogId, protocolVersion: "1.0",
  title: "DeviceOps Jarvis read-only case catalog", components, functions: {},
  $defs: { anyComponent: { oneOf: Object.keys(components).map(name => ({ $ref: "#/components/" + name })) }, anyFunction: false },
};

const layout = [
  { id: "root", component: "CaseStack", children: ["suggestions"] },
  { id: "suggestions", component: "CaseSuggestions", cards: { "@path": "/cards" }, notice: { "@path": "/notice" } },
];
const notices = ["none", "withdrawn", "access-lost", "version-changed"];
const caseStatuses = ["applicable", "inspect"];
const evidenceLevels = ["isolated-loop", "fixture"];
const literal = (maxLength) => ({
  type: "string", minLength: 1, maxLength, pattern: "^[^\\u0000-\\u001f\\u007f-\\u009f\\u202a-\\u202e\\u2066-\\u2069]+$",
});
const object = properties => ({ type: "object", properties, required: Object.keys(properties), additionalProperties: false });
const condition = object({ name: literal(24), current: literal(90), expected: literal(90), matches: { type: "boolean" } });
const card = object({
  rank: { type: "integer", minimum: 1, maximum: 5 }, title: literal(70), status: { enum: caseStatuses },
  evidence: { enum: evidenceLevels }, basis: literal(110), limitation: literal(110), counterexample: literal(110),
  conditions: { type: "array", minItems: 1, maxItems: 4, items: condition },
});
export const caseDataSchema = {
  $schema: schemaDialect, $id: "deviceops:jarvis.case-data.v1",
  ...object({ notice: { enum: notices }, cards: { type: "array", maxItems: 5, items: card } }),
  allOf: [
    { if: { properties: { notice: { enum: ["access-lost", "version-changed"] } } },
      then: { properties: { cards: { maxItems: 0 } } } },
  ],
};

export function makeCaseSurface(eventId, dataModel) {
  return { version: "1.0", createSurface: {
    surfaceId: "cases-" + eventId, catalogId: caseCatalogId, sendDataModel: false, components: structuredClone(layout), dataModel,
  } };
}

const exact = (value, shape) => value && typeof value === "object" && !Array.isArray(value) &&
  Object.keys(value).length === Object.keys(shape).length && Object.keys(shape).every(key => Object.hasOwn(value, key));
const validText = (value, shape) => typeof value === "string" && value.length >= shape.minLength &&
  value.length <= shape.maxLength && new RegExp(shape.pattern).test(value);

export function validateCaseSurface(message) {
  const surface = message?.createSurface;
  if (!exact(message, { version: 0, createSurface: 0 }) || message.version !== "1.0" ||
      !exact(surface, { surfaceId: 0, catalogId: 0, sendDataModel: 0, components: 0, dataModel: 0 }) ||
      surface.catalogId !== caseCatalogId || surface.sendDataModel !== false ||
      typeof surface.surfaceId !== "string" || !/^cases-[a-z0-9-]{1,64}$/.test(surface.surfaceId) ||
      JSON.stringify(surface.components) !== JSON.stringify(layout)) {
    throw new Error("不支持的案例 A2UI 布局");
  }
  const model = surface.dataModel;
  if (!exact(model, caseDataSchema.properties) || !notices.includes(model.notice) ||
      !Array.isArray(model.cards) || model.cards.length > 5 ||
      (["access-lost", "version-changed"].includes(model.notice) && model.cards.length !== 0) ||
      !model.cards.every((row, index) => exact(row, card.properties) && row.rank === index + 1 &&
        caseStatuses.includes(row.status) && evidenceLevels.includes(row.evidence) &&
        ["title", "basis", "limitation", "counterexample"].every(key => validText(row[key], card.properties[key])) &&
        Array.isArray(row.conditions) && row.conditions.length >= 1 && row.conditions.length <= 4 &&
        row.conditions.every(test => exact(test, condition.properties) && typeof test.matches === "boolean" &&
          ["name", "current", "expected"].every(key => validText(test[key], condition.properties[key]))) &&
        (row.status !== "applicable" || row.conditions.every(test => test.matches)))) {
    throw new Error("案例 A2UI 数据契约不匹配");
  }
  return surface;
}
