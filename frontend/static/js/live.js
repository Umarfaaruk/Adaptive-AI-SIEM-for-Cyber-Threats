const POLL_MS = 6000;

async function refresh(element) {
  try {
    const response = await fetch(element.dataset.url);
    if (response.ok) element.innerHTML = await response.text();
  } catch {
    // Offline or restarting: keep the last data and try again on the next poll.
  }
}

const events = document.getElementById("live-events");
refresh(document.getElementById("live-feed"));
setInterval(() => {
  if (!document.hidden) refresh(events);
}, POLL_MS);
