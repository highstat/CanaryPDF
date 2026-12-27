(() => {
  "use strict";

  const form = document.getElementById("terminal-form");
  const actionRows = Array.from(document.querySelectorAll(".action-row"));
  const selectedProfileInput = document.getElementById("selected-profile");
  const paramIp = document.getElementById("param-ip");
  const paramPort = document.getElementById("param-port");
  const paramText = document.getElementById("param-text");
  const baseUrlInput = document.getElementById("base-url");
  const buildBtn = document.getElementById("build-btn");
  const feedLog = document.getElementById("feed-log");
  const feedStatus = document.getElementById("feed-status");

  let isSubmitting = false;
  let seenHitCount = 0;
  let pollingInterval = null;

  function appendFeedLine(html, className = "") {
    const line = document.createElement("div");
    line.className = `feed-line ${className}`.trim();
    line.innerHTML = html;
    feedLog.appendChild(line);
    feedLog.scrollTop = feedLog.scrollHeight;
  }

  function setActiveProfile(targetRow) {
    actionRows.forEach((row) => {
      const active = row === targetRow;
      row.classList.toggle("is-active", active);
      row.setAttribute("aria-checked", String(active));
    });
    if (targetRow && targetRow.dataset.profile) {
      selectedProfileInput.value = targetRow.dataset.profile;
    }
  }

  actionRows.forEach((row, index) => {
    row.addEventListener("click", () => setActiveProfile(row));
    row.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        setActiveProfile(row);
      } else if (e.key === "ArrowDown") {
        e.preventDefault();
        const next = actionRows[(index + 1) % actionRows.length];
        next.focus();
        setActiveProfile(next);
      } else if (e.key === "ArrowUp") {
        e.preventDefault();
        const prev = actionRows[(index - 1 + actionRows.length) % actionRows.length];
        prev.focus();
        setActiveProfile(prev);
      }
    });
  });

  const seenHitKeys = new Set();

  async function pollHits() {
    try {
      const res = await fetch("/api/hits", { cache: "no-store" });
      if (!res.ok) return;
      const data = await res.json();
      if (!data || !Array.isArray(data.hits)) return;

      const currentHits = data.hits;
      const newHits = [];
      for (const hit of currentHits) {
        const key = `${hit.ts}_${hit.token}_${hit.kind}_${hit.src_ip}`;
        if (!seenHitKeys.has(key)) {
          seenHitKeys.add(key);
          newHits.push(hit);
        }
      }

      if (newHits.length > 0) {
        // Oldest new hit first
        newHits.reverse().forEach((hit) => {
          const timeStr = hit.iso || new Date().toLocaleTimeString();
          const trigger = hit.display_kind || hit.kind;
          const ip = hit.src_ip || "unknown";
          const client = hit.client || "Client";
          appendFeedLine(
            `&gt; [★ ПЕРЕХОД ЗАФИКСИРОВАН ★] ${timeStr} | ${trigger} | IP: ${ip} | ${client}`,
            "hit"
          );
        });
        feedStatus.textContent = `ПЕРЕХОДОВ: ${seenHitKeys.size}`;
      }
    } catch (_err) {
      // background polling
    }
  }

  async function handleBuild(e) {
    e.preventDefault();
    if (isSubmitting) return;

    isSubmitting = true;
    buildBtn.classList.add("is-loading");
    buildBtn.querySelector(".btn-text").textContent = "> СБОРКА CANARY PDF...";
    feedStatus.textContent = "СБОРКА...";

    const profile = selectedProfileInput.value || "link";
    const ip = paramIp.value.trim() || "127.0.0.1";
    const port = parseInt(paramPort.value.trim(), 10) || 8080;
    const text = paramText.value.trim() || "Access Code: 9481-DEMO-KEY";

    // Build callback base matching user input
    const baseCallback = `http://${ip}:${port}`;

    const payload = {
      profile: profile,
      ip: ip,
      port: port,
      text: text,
      url: baseCallback,
    };

    appendFeedLine(`&gt; Сборка PDF [${profile}] с колбэком на ${baseCallback}...`);

    try {
      const res = await fetch("/api/build", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });

      const data = await res.json();

      if (!res.ok || !data.ok) {
        const err = data.error || (data.errors && data.errors[0]?.error) || "Ошибка сборки";
        appendFeedLine(`&gt; [ОШИБКА] ${err}`, "dim-line");
        feedStatus.textContent = "ОШИБКА";
        return;
      }

      const results = data.results || [];
      results.forEach((item) => {
        appendFeedLine(
          `&gt; [ГОТОВО] Скачать PDF: <a href="${item.download_url}" target="_blank" download>${item.file}</a> (${item.display})`,
          "success"
        );
        appendFeedLine(
          `&gt; Callback URL: <a href="${item.callback_url}" target="_blank" class="test-probe-link">${item.callback_url}</a> [кликните для проверки логгера]`,
          "dim-line"
        );
      });

      appendFeedLine(
        "&gt; [ОЖИДАНИЕ] Откройте созданный PDF (или кликните по странице). Терминал немедленно залогирует переход.",
        "success"
      );
      feedStatus.textContent = "ОЖИДАНИЕ ПЕРЕХОДОВ";

    } catch (err) {
      appendFeedLine(`&gt; [ОШИБКА СЕТИ] ${err.message}`, "dim-line");
      feedStatus.textContent = "СБОЙ";
    } finally {
      isSubmitting = false;
      buildBtn.classList.remove("is-loading");
      buildBtn.querySelector(".btn-text").textContent = "> СГЕНЕРИРОВАТЬ CANARY PDF";
    }
  }

  form.addEventListener("submit", handleBuild);

  // Poll hits continuously from page load
  pollHits();
  setInterval(pollHits, 1500);
})();
