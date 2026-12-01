import app, { initializeApp } from "../src/server.js";

export default async function handler(request, response) {
  try {
    await initializeApp();
    return app(request, response);
  } catch (error) {
    console.error("Could not initialize the database:", error);
    return response.status(500).json({ error: "The API could not connect to its database." });
  }
}
