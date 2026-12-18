import app, { initializeApp, refreshApartmentStatuses } from "./server.js";

const port = Number(process.env.PORT || 3000);

initializeApp()
  .then(async () => {
    await refreshApartmentStatuses();

    const statusRefreshTimer = setInterval(() => {
      refreshApartmentStatuses().catch((error) => {
        console.error("Could not refresh apartment statuses:", error);
      });
    }, 60 * 1000);
    statusRefreshTimer.unref();

    app.listen(port, () => {
      console.log(`WEST WIND APARTMENT API listening on port ${port}`);
    });
  })
  .catch((error) => {
    console.error("Could not initialize the database:", error);
    process.exitCode = 1;
  });
