(function () {
  const body = document.body;
  const userId = body.dataset.userId || "guest";
  const csrfToken = body.dataset.csrfToken || "";
  const OFFLINE_KEY = `expense_offline_queue_${userId}`;

  // 0. Responsive Mobile Navigation Drawer
  const navToggleBtn = document.getElementById("nav-toggle-btn");
  const navDrawer = document.getElementById("nav-drawer");
  if (navToggleBtn && navDrawer) {
    navToggleBtn.addEventListener("click", function () {
      const isOpen = navDrawer.classList.toggle("open");
      navToggleBtn.setAttribute("aria-expanded", isOpen ? "true" : "false");
    });
  }

  // 1. Dynamic Income/Expense category switching
  const txTypeSelect = document.getElementById("transaction_type");
  const categorySelect = document.getElementById("category");

  function syncCategoryOptions() {
    if (!txTypeSelect || !categorySelect) return;
    const mode = txTypeSelect.value;
    const expenseOptGroup = categorySelect.querySelector('optgroup[label="Expense Categories"]');
    const incomeOptGroup = categorySelect.querySelector('optgroup[label="Income Categories"]');
    if (!expenseOptGroup || !incomeOptGroup) return;

    const showIncome = mode === "Income";
    expenseOptGroup.hidden = showIncome;
    incomeOptGroup.hidden = !showIncome;

    const selectedOpt = categorySelect.options[categorySelect.selectedIndex];
    if (selectedOpt && selectedOpt.parentElement && selectedOpt.parentElement.hidden) {
      const targetGroup = showIncome ? incomeOptGroup : expenseOptGroup;
      if (targetGroup.children.length > 0) {
        categorySelect.value = targetGroup.children[0].value;
      }
    }
  }

  if (txTypeSelect && categorySelect) {
    txTypeSelect.addEventListener("change", syncCategoryOptions);
    syncCategoryOptions();
  }

  // 2. Smart Auto-Category Suggester (calls transparent rule endpoint)
  const titleInput = document.getElementById("tx_title");
  const suggestBox = document.getElementById("category-suggest-box");
  let suggestTimer = null;

  if (titleInput && categorySelect && suggestBox) {
    titleInput.addEventListener("input", function () {
      clearTimeout(suggestTimer);
      const titleVal = titleInput.value.trim();
      if (titleVal.length < 2) {
        suggestBox.innerHTML = "";
        return;
      }
      suggestTimer = setTimeout(async function () {
        if (!navigator.onLine) return;
        const txType = txTypeSelect ? txTypeSelect.value : "Expense";
        try {
          const res = await fetch(
            `/api/suggest-category?title=${encodeURIComponent(titleVal)}&type=${encodeURIComponent(txType)}`
          );
          if (!res.ok) return;
          const data = await res.json();
          if (data.category && data.matched_keyword) {
            const pill = document.createElement("button");
            pill.type = "button";
            pill.className = "suggest-pill";
            pill.textContent = `Suggested: ${data.category} (${data.reason}) - Click to apply`;
            pill.addEventListener("click", function () {
              categorySelect.value = data.category;
            });
            suggestBox.innerHTML = "";
            suggestBox.appendChild(pill);
          } else {
            suggestBox.innerHTML = "";
          }
        } catch (_err) {
          // Ignore network errors while typing
        }
      }, 260);
    });
  }

  // 3. Offline Queue & Sync Engine (bridges Chitrabhanu et al. 2026 gap)
  const statusPill = document.getElementById("network-status-pill");
  const offlineBanner = document.getElementById("offline-banner");
  const offlineCountSpan = document.getElementById("offline-count");
  const syncNowBtn = document.getElementById("sync-offline-btn");
  const quickAddForm = document.getElementById("quick-add-form");
  let simulatedOffline = false;

  function getQueue() {
    try {
      return JSON.parse(localStorage.getItem(OFFLINE_KEY) || "[]");
    } catch (_e) {
      return [];
    }
  }

  function saveQueue(items) {
    localStorage.setItem(OFFLINE_KEY, JSON.stringify(items));
    renderOfflineState();
  }

  function isOfflineNow() {
    return simulatedOffline || !navigator.onLine;
  }

  function renderOfflineState() {
    const queue = getQueue();
    if (statusPill) {
      if (isOfflineNow()) {
        statusPill.textContent = "Offline Mode (Drafts Local)";
        statusPill.classList.add("offline");
      } else {
        statusPill.textContent = "Online Sync Ready";
        statusPill.classList.remove("offline");
      }
    }
    if (offlineBanner && offlineCountSpan) {
      if (queue.length > 0 || isOfflineNow()) {
        offlineBanner.classList.add("visible");
        offlineCountSpan.textContent = String(queue.length);
      } else {
        offlineBanner.classList.remove("visible");
      }
    }
  }

  async function syncQueue() {
    if (isOfflineNow()) return;
    const queue = getQueue();
    if (queue.length === 0) return;

    try {
      const res = await fetch("/api/sync-offline", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": csrfToken,
        },
        body: JSON.stringify({ transactions: queue }),
      });
      if (!res.ok) return;
      const data = await res.json();
      if (data.synced > 0) {
        localStorage.removeItem(OFFLINE_KEY);
        window.location.reload();
      }
    } catch (_err) {
      // Keep drafts safe in localStorage if server is unreachable
    }
  }

  if (statusPill) {
    statusPill.title = "Click to toggle simulated Offline Mode for testing offline queue sync";
    statusPill.addEventListener("click", function () {
      simulatedOffline = !simulatedOffline;
      renderOfflineState();
      if (!simulatedOffline) {
        syncQueue();
      }
    });
  }

  if (syncNowBtn) {
    syncNowBtn.addEventListener("click", syncQueue);
  }

  if (quickAddForm) {
    quickAddForm.addEventListener("submit", function (event) {
      if (!isOfflineNow()) return;
      event.preventDefault();
      const formData = new FormData(quickAddForm);
      const draft = {
        title: formData.get("title") || "",
        amount: formData.get("amount") || "",
        category: formData.get("category") || "Other",
        transaction_type: formData.get("transaction_type") || "Expense",
        date: formData.get("date") || "",
        payment_method: formData.get("payment_method") || "UPI",
        note: (formData.get("note") || "") + " [Saved Offline]",
      };
      const queue = getQueue();
      queue.push(draft);
      saveQueue(queue);
      quickAddForm.reset();
      syncCategoryOptions();
    });
  }

  window.addEventListener("online", function () {
    renderOfflineState();
    syncQueue();
  });
  window.addEventListener("offline", renderOfflineState);

  renderOfflineState();
  if (!isOfflineNow() && getQueue().length > 0) {
    syncQueue();
  }
})();
