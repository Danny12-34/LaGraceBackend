import app, { initializeApp } from "./server.js";

export default async function handler(request, response) {
  const apiPath = request.query?.__api_path;
  if (typeof apiPath !== "string" || !apiPath) {
    return response.status(400).json({ error: "API path is missing." });
  }

  const rewrittenUrl = new URL(request.url, `http://${request.headers.host || "localhost"}`);
  rewrittenUrl.searchParams.delete("__api_path");
  request.url = `/api/${apiPath.replace(/^\/+/, "")}${rewrittenUrl.search}`;

  try {
    await initializeApp();
    return app(request, response);
  } catch (error) {
    console.error("Could not initialize the database:", error);
    return response.status(500).json({ error: "The API could not connect to its database." });
  }
}
