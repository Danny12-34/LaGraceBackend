import app, { initializeApp } from "./server.js";

const port = Number(process.env.PORT || 3000);

initializeApp()
  .then(() => {
    app.listen(port, () => {
      console.log(`WEST WIND APARTMENT API listening on port ${port}`);
    });
  })
  .catch((error) => {
    console.error("Could not initialize the database:", error);
    process.exitCode = 1;
  });
