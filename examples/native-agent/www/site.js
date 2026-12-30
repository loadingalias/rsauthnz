// The access that a nurse can give to an agent, and the words for it.
import { configure } from "/rsauthnz-components.js";

const actions = {
  "ehr:chart.read": "Read the chart",
  "ehr:vitals.record": "Record vital signs",
  "ehr:dose.record": "Record a dose",
};
const wards = { "ehr:north-general/ward-4b": "Ward 4B", "ehr:north-general/ward-5a": "Ward 5A" };
configure({
  permissions: Object.keys(wards).flatMap((resource) => Object.keys(actions).map((action) => ({ resource, action }))),
  words: { ...actions, ...wards },
});
