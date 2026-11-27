import { createApp } from "./app.ts";
import { XWorkmateProfileDO } from "./durable_object.ts";

const app = createApp();

export { XWorkmateProfileDO };

export default {
  fetch: app.fetch,
};
