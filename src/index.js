import app, { initializeApp } from "./server.js";

const port = Number(process.env.PORT || 3000);

initializeApp()
  .then(() => {
    app.listen(port, () => {
      console.log(`La Grâce Apartments API listening on port ${port}`);
    });
  })
  .catch((error) => {
    console.error("Could not initialize the database:", error);
    process.exitCode = 1;
  });
