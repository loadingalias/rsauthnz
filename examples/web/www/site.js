// What the components of each page show: the access that a person can give to an agent, and the words for it.
import { configure } from "/rsauthnz-components.js";

configure({
  permissions: [{
    resource: "web:orders",
    action: "web:orders.place",
    // 50 euros for each week, and an approval of each order over 20 euros. The person can change the two amounts.
    budget: { unit: "iso4217:EUR", limit: 5000, period: 7 * 24 * 60 * 60, threshold: 2000 },
  }],
  words: { "web:orders": "", "web:orders.place": "Order for you" },
});
