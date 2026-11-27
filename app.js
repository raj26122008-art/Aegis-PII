
"use strict";

document.addEventListener("DOMContentLoaded", () => {
  // ==========================================
  // 1. PII CONFIGURATION
  // ==========================================

  const PII_TYPES = {
    CARD: {
      label: "Credit Card",
      tag: "[CARD_REDACTED]",
      prefix: "CARD_"
    },
    AADHAAR: {
      label: "Aadhaar",
      tag: "[AADHAAR_REDACTED]",
      prefix: "AADHAAR_"
    },
    PAN: {
      label: "PAN",
      tag: "[PAN_REDACTED]",
      prefix: "PAN_"
    },
    IP: {
      label: "IP address",
      tag: "[IP_REDACTED]",
      prefix: "IP_"
    },
    EMAIL: {
      label: "Email",
      tag: "[EMAIL_REDACTED]",
      prefix: "USER_EMAIL_"
    },
    PHONE: {
      label: "Phone",
      tag: "[PHONE_REDACTED]",
      prefix: "PHONE_"
    }
  };

  // Detection priority:
  // Card -> Aadhaar -> PAN -> IP -> Email -> Phone

  const PATTERNS = [
    {
      type: "CARD",
      regex: /(?<![A-Za-z0-9])(?:\d[ -]?){12,18}\d(?![A-Za-z0-9])/g
    },
    {
      type: "AADHAAR",
      regex: /(?<![A-Za-z0-9])[2-9]\d{3}(?:[ -]?\d{4}){2}(?![A-Za-z0-9])/g
    },
    {
      type: "PAN",
      regex: /(?<![A-Za-z0-9])[A-Z]{5}\d{4}[A-Z](?![A-Za-z0-9])/g
    },
    {
      type: "IPV6",
      regex: /(?<![A-Za-z\d:])(?:[A-Fa-f\d]{0,4}:){2,7}(?:[A-Fa-f\d]{0,4}|(?:\d{1,3}\.){3}\d{1,3})(?![A-Za-z\d:.])/g
    },
    {
      type: "IP",
      regex: /(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?![\d.])/g
    },
    {
      type: "EMAIL",
      regex: /(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}(?![A-Za-z0-9_-])/g
    },
    {
      type: "PHONE",
      regex: /(?<![\dA-Za-z])(?:\+91[ -]?)?[6-9]\d{4}[ -]?\d{5}(?![\dA-Za-z])/g
    },
    {
      type: "PHONE",
      regex: /(?<![\dA-Za-z])\+\d{1,3}(?:[ .()-]?\d){7,12}(?![\dA-Za-z])/g
    },
    {
      type: "PHONE",
      regex: /(?<![A-Za-z0-9])(?:\([2-9]\d{2}\)[ -]?\d{3}[ -]?\d{4}|[2-9]\d{2}[ -]\d{3}[ -]\d{4})(?![A-Za-z0-9])/g
    }
  ];

  // ==========================================
  // 2. DOM ELEMENTS
  // ==========================================

  const inputText = document.getElementById("inputText");
  const output = document.getElementById("output");

  const highlightedSource = document.getElementById("highlightedSource");
  const toggleViewBtn = document.getElementById("toggleViewBtn");

  const fileInput = document.getElementById("fileInput");
  const fileName = document.getElementById("fileName");
  const fileDropzone = document.getElementById("fileDropzone");
  const loadSampleBtn = document.getElementById("loadSample");
  const clearBtn = document.getElementById("clearBtn");
  const downloadBtn = document.getElementById("downloadBtn");
  const copyBtn = document.getElementById("copyBtn");
  const characterCount = document.getElementById("characterCount");
  const lineCount = document.getElementById("lineCount");
  const tabButtons = document.querySelectorAll(".tab-button");
  const workspacePanel = document.getElementById("workspacePanel");
  const securityPanel = document.getElementById("securityPanel");
  const promptLogPanel = document.getElementById("promptLogPanel");
  const runSecurityTestsBtn = document.getElementById("runSecurityTests");
  const securityTestSummary = document.getElementById("securityTestSummary");
  const securityTestResults = document.getElementById("securityTestResults");

  const mappingTable = document.getElementById("mappingTable");
  const mapping = document.getElementById("mapping");

  const totalCount = document.getElementById("totalCount");
  const countEmail = document.getElementById("countEmail");
  const countPhone = document.getElementById("countPhone");
  const countIP = document.getElementById("countIP");
  const countPAN = document.getElementById("countPAN");
  const countAadhaar = document.getElementById("countAadhaar");
  const countCard = document.getElementById("countCard");
  const countFalsePositive = document.getElementById("countFalsePositive");

  const modeInputs = document.querySelectorAll('input[name="mode"]');

  // Check that the expected HTML elements exist.
  const requiredElements = [
    inputText,
    output,
    highlightedSource,
    toggleViewBtn,
    fileInput,
    fileDropzone,
    loadSampleBtn,
    clearBtn,
    downloadBtn,
    copyBtn,
    characterCount,
    lineCount,
    workspacePanel,
    securityPanel,
    promptLogPanel,
    runSecurityTestsBtn,
    securityTestSummary,
    securityTestResults,
    mappingTable,
    mapping,
    totalCount,
    countEmail,
    countPhone,
    countIP,
    countPAN,
    countAadhaar,
    countCard,
    countFalsePositive
  ];

  if (requiredElements.some(element => !element)) {
    console.error(
      "PII Sanitizer: One or more required HTML elements are missing."
    );
    return;
  }

  // ==========================================
  // 3. APPLICATION STATE
  // ==========================================

  let sanitizedText = "";
  let currentFileType = "txt";
  let highlightedViewActive = false;

  // ==========================================
  // 4. LUHN VALIDATION
  // ==========================================

  function luhnCheck(number) {
    const digits = number.replace(/\D/g, "");

    if (digits.length < 13 || digits.length > 19) {
      return false;
    }

    let sum = 0;
    let doubleDigit = false;

    for (let i = digits.length - 1; i >= 0; i--) {
      let digit = Number(digits[i]);

      if (doubleDigit) {
        digit *= 2;

        if (digit > 9) {
          digit -= 9;
        }
      }

      sum += digit;
      doubleDigit = !doubleDigit;
    }

    return sum % 10 === 0;
  }

  // ==========================================
  // 5. PII DETECTION
  // ==========================================

  function isValidIPv6(value) {
    try {
      new URL("http://[" + value + "]/");
      return true;
    } catch (error) {
      return false;
    }
  }

  function detectPII(text) {
    const matches = [];

    // Tracks characters already examined by higher-priority patterns.
    const occupied = new Uint8Array(text.length);

    const counts = {
      EMAIL: 0,
      PHONE: 0,
      IP: 0,
      PAN: 0,
      AADHAAR: 0,
      CARD: 0
    };

    let falsePositiveCount = 0;

    for (const pattern of PATTERNS) {
      const regex = new RegExp(
        pattern.regex.source,
        pattern.regex.flags
      );

      let match;

      while ((match = regex.exec(text)) !== null) {
        const start = match.index;
        const end = start + match[0].length;
        const raw = match[0];
        const type = pattern.type === "IPV6" ? "IP" : pattern.type;

        if (pattern.type === "IPV6" && !isValidIPv6(raw)) {
          continue;
        }

        // Skip candidates overlapping previously detected PII.
        let overlap = false;

        for (let i = start; i < end; i++) {
          if (occupied[i]) {
            overlap = true;
            break;
          }
        }

        if (overlap) {
          continue;
        }

        // Credit card candidates must pass Luhn.
        if (pattern.type === "CARD") {
          const valid = luhnCheck(raw);

          if (!valid) {
            falsePositiveCount++;

            // Reserve the invalid candidate so it cannot be
            // partially redacted as another PII category.
            for (let i = start; i < end; i++) {
              occupied[i] = 1;
            }

            continue;
          }
        }

        // Mark the accepted match as occupied.
        for (let i = start; i < end; i++) {
          occupied[i] = 1;
        }

        matches.push({
          type,
          start,
          end,
          raw
        });

        counts[type]++;
      }
    }

    matches.sort((a, b) => a.start - b.start);

    return {
      matches,
      counts,
      falsePositiveCount
    };
  }

  // ==========================================
  // 6. REDACTION MODE
  // ==========================================

  function getMode() {
    const selected = document.querySelector(
      'input[name="mode"]:checked'
    );

    return selected ? selected.value : "A";
  }

  // ==========================================
  // 7. PARTIAL MASKING HELPERS
  // ==========================================

  function maskDigitsPreservingFormat(value) {
    const digits = value.replace(/\D/g, "");

    if (digits.length <= 4) {
      return value;
    }

    const maskedDigits =
      "X".repeat(digits.length - 4) + digits.slice(-4);

    let digitIndex = 0;
    let result = "";

    for (const character of value) {
      if (/\d/.test(character)) {
        result += maskedDigits[digitIndex];
        digitIndex++;
      } else {
        result += character;
      }
    }

    return result;
  }

  function partialMask(type, raw) {
    switch (type) {
      case "EMAIL": {
        const separator = raw.lastIndexOf("@");

        if (separator === -1) {
          return raw;
        }

        const username = raw.slice(0, separator);
        const domain = raw.slice(separator + 1);

        return (
          (username.length === 1
            ? "*"
            : username[0] + "*".repeat(username.length - 1)) +
          "@" +
          domain
        );
      }

      case "PHONE":
      case "CARD":
      case "AADHAAR":
        return maskDigitsPreservingFormat(raw);

      case "PAN": {
        return raw[0] + raw[1] +
          "X".repeat(raw.length - 3) +
          raw[raw.length - 1];
      }

      case "IP": {
        if (raw.includes(":")) {
          const groups = raw.split(":").filter(Boolean);

          if (raw.includes(".")) {
            return groups[0] + ":...";
          }

          if (groups.length < 2) {
            return "::X";
          }

          return groups[0] + ":...:" + groups[groups.length - 1];
        }

        const octets = raw.split(".");

        return (
          octets[0] +
          "." +
          octets[1] +
          ".XXX.XXX"
        );
      }

      default:
        return raw;
    }
  }

  // ==========================================
  // 8. PSEUDONYMIZATION
  // ==========================================

  function normalizeValue(type, raw) {
    switch (type) {
      case "PHONE":
      case "CARD":
      case "AADHAAR":
        return raw.replace(/\D/g, "");

      case "EMAIL":
        return raw.toLowerCase();

      case "PAN":
        return raw.toUpperCase();

      case "IP":
        return raw.toLowerCase();

      default:
        return raw;
    }
  }

  function createPseudonyms(matches) {
    const valueToToken = new Map();
    const tokenDetails = new Map();

    const counters = {
      EMAIL: 0,
      PHONE: 0,
      IP: 0,
      PAN: 0,
      AADHAAR: 0,
      CARD: 0
    };

    const replacements = [];

    for (const match of matches) {
      const normalized = normalizeValue(
        match.type,
        match.raw
      );

      // Include category in the key to prevent cross-category collisions.
      const key = match.type + ":" + normalized;

      let token = valueToToken.get(key);

      if (!token) {
        counters[match.type]++;

        const number = String(
          counters[match.type]
        ).padStart(2, "0");

        token = PII_TYPES[match.type].prefix + number;

        valueToToken.set(key, token);

        tokenDetails.set(token, {
          category: PII_TYPES[match.type].label,
          count: 0
        });
      }

      // Count every occurrence, not just unique values.
      const details = tokenDetails.get(token);
      details.count++;

      replacements.push({
        ...match,
        replacement: token
      });
    }

    return {
      replacements,
      tokenDetails
    };
  }

  // ==========================================
  // 9. CREATE REPLACEMENTS
  // ==========================================

  function createReplacements(matches, mode) {
    if (mode === "C") {
      return createPseudonyms(matches);
    }

    const replacements = matches.map(match => {
      let replacement;

      if (mode === "A") {
        replacement = PII_TYPES[match.type].tag;
      } else {
        replacement = partialMask(
          match.type,
          match.raw
        );
      }

      return {
        ...match,
        replacement
      };
    });

    return {
      replacements,
      tokenDetails: new Map()
    };
  }

  // ==========================================
  // 10. SAFE DOM RENDERING
  // ==========================================

  function appendText(container, value) {
    container.appendChild(
      document.createTextNode(value)
    );
  }

  function appendHighlightedText(container, value, type) {
    const span = document.createElement("span");

    span.className = "highlight-" + type.toLowerCase();
    span.textContent = value;

    container.appendChild(span);
  }

  function appendSourceHighlight(container, value, type) {
    const span = document.createElement("span");

    span.className = "highlight-" + type.toLowerCase();
    span.textContent = value;

    container.appendChild(span);
  }

  // ==========================================
  // 11. RENDER ORIGINAL TEXT HIGHLIGHTS
  // ==========================================

  function renderSourceHighlights(text, matches) {
    const fragment = document.createDocumentFragment();

    let lastIndex = 0;

    for (const match of matches) {
      appendText(
        fragment,
        text.slice(lastIndex, match.start)
      );

      appendSourceHighlight(
        fragment,
        match.raw,
        match.type
      );

      lastIndex = match.end;
    }

    appendText(fragment, text.slice(lastIndex));

    highlightedSource.replaceChildren(fragment);
  }

  // ==========================================
  // 12. RENDER SANITIZED OUTPUT
  // ==========================================

  function renderOutput(text, replacements) {
    const fragment = document.createDocumentFragment();

    let result = "";
    let lastIndex = 0;

    for (const match of replacements) {
      const unchanged = text.slice(
        lastIndex,
        match.start
      );

      result += unchanged;
      appendText(fragment, unchanged);

      result += match.replacement;

      appendHighlightedText(
        fragment,
        match.replacement,
        match.type
      );

      lastIndex = match.end;
    }

    const remaining = text.slice(lastIndex);

    result += remaining;
    appendText(fragment, remaining);

    output.replaceChildren(fragment);

    // Store plain text separately for copying and downloading.
    sanitizedText = result;
  }

  // ==========================================
  // 13. UPDATE AUDIT COUNTERS
  // ==========================================

  function updateCounters(counts, falsePositiveCount) {
    const total =
      counts.EMAIL +
      counts.PHONE +
      counts.IP +
      counts.PAN +
      counts.AADHAAR +
      counts.CARD;

    totalCount.textContent = total;

    countEmail.textContent = counts.EMAIL;
    countPhone.textContent = counts.PHONE;
    countIP.textContent = counts.IP;
    countPAN.textContent = counts.PAN;
    countAadhaar.textContent = counts.AADHAAR;
    countCard.textContent = counts.CARD;

    countFalsePositive.textContent = falsePositiveCount;
  }

  // ==========================================
  // 14. PSEUDONYM MAPPING TABLE
  // ==========================================

  function renderMappingTable(tokenDetails) {
    mapping.replaceChildren();

    const header = document.createElement("tr");

    ["Token", "Category", "Count"].forEach(label => {
      const th = document.createElement("th");
      th.textContent = label;
      header.appendChild(th);
    });

    mapping.appendChild(header);

    for (const [token, details] of tokenDetails) {
      const row = document.createElement("tr");

      const tokenCell = document.createElement("td");
      const categoryCell = document.createElement("td");
      const countCell = document.createElement("td");

      tokenCell.textContent = token;
      categoryCell.textContent = details.category;
      countCell.textContent = details.count;

      row.appendChild(tokenCell);
      row.appendChild(categoryCell);
      row.appendChild(countCell);

      mapping.appendChild(row);
    }

    mappingTable.hidden = false;
  }

  // ==========================================
  // 15. MAIN PROCESSING FUNCTION
  // ==========================================

  function processAll() {
    const text = inputText.value;
    const mode = getMode();

    characterCount.textContent = text.length.toLocaleString();
    lineCount.textContent = String(text.split(/\r\n|\r|\n/).length);

    const detection = detectPII(text);

    const result = createReplacements(
      detection.matches,
      mode
    );

    updateCounters(
      detection.counts,
      detection.falsePositiveCount
    );

    renderSourceHighlights(
      text,
      detection.matches
    );

    renderOutput(
      text,
      result.replacements
    );

    if (mode === "C") {
      renderMappingTable(result.tokenDetails);
      mappingTable.open = true;
    } else {
      mappingTable.open = false;
      mappingTable.hidden = true;
    }

    if (highlightedViewActive) {
      inputText.hidden = true;
      highlightedSource.hidden = false;
    }
  }

  // ==========================================
  // 16. SAMPLE DATA
  // ==========================================

  const sampleText = `
CUSTOMER SUPPORT REPORT

Customer: Example User

Email: jane.doe@example.invalid
Repeated email: jane.doe@example.invalid

Phone: +91-90000 00000
Repeated phone: +91-90000 00000

Another phone: (202) 555-0100

IPv4 address: 192.0.2.25
IPv6 address: 2001:db8::1
Repeated IP: 192.0.2.25

PAN number: ABCDE1234F
Repeated PAN: ABCDE1234F

Aadhaar number: 2345 6789 0123
Repeated Aadhaar: 2345 6789 0123

Valid test card: 4111 1111 1111 1111
Another valid test card: 5555 5555 5555 4444

Invalid synthetic number:
4111 1111 1111 1119

This invalid synthetic number should remain unchanged
because it fails the Luhn validation.

CSV EXAMPLE:

email,phone,ip,pan,aadhaar,card
jane.doe@example.invalid,+91-90000 00000,192.0.2.5,ABCDE1234F,2345-6789-0123,4111111111111111

END OF REPORT
`;

  // ==========================================
  // 17. LOAD SAMPLE BUTTON
  // ==========================================

  loadSampleBtn.addEventListener("click", () => {
    inputText.value = sampleText.trim();

    currentFileType = "txt";

    fileInput.value = "";
    fileName.textContent = "Synthetic sample loaded";
    highlightedViewActive = false;
    inputText.hidden = false;
    highlightedSource.hidden = true;
    toggleViewBtn.textContent = "Show Highlighted";

    processAll();

    showStatus("Sample data loaded successfully.");
  });

  // ==========================================
  // 18. FILE UPLOAD
  // ==========================================

  const MAX_FILE_SIZE = 5 * 1024 * 1024;
  const MIME_TYPES = {
    txt: ["", "text/plain"],
    csv: ["", "text/csv", "application/vnd.ms-excel"]
  };

  function loadFile(file) {
    if (!file) {
      return;
    }

    const extension = file.name.split(".").pop().toLowerCase();

    if (!Object.prototype.hasOwnProperty.call(MIME_TYPES, extension)) {
      showStatus("Please choose a TXT or CSV file.", true);
      fileInput.value = "";
      fileName.textContent = "TXT/CSV, up to 5 MB";
      return;
    }

    if (file.size > MAX_FILE_SIZE) {
      showStatus("Files must be 5 MB or smaller.", true);
      fileInput.value = "";
      fileName.textContent = "TXT/CSV, up to 5 MB";
      return;
    }

    const mimeType = (file.type || "").toLowerCase().split(";")[0];

    if (!MIME_TYPES[extension].includes(mimeType)) {
      showStatus("The selected file type does not match its extension.", true);
      fileInput.value = "";
      fileName.textContent = "TXT/CSV, up to 5 MB";
      return;
    }

    const reader = new FileReader();

    reader.onload = () => {
      if (typeof reader.result !== "string") {
        showStatus("Unable to read this file as text.", true);
        return;
      }

      inputText.value = reader.result;
      currentFileType = extension;
      fileName.textContent = file.name;
      highlightedViewActive = false;
      inputText.hidden = false;
      highlightedSource.hidden = true;
      toggleViewBtn.textContent = "Show Highlighted";

      processAll();
      showStatus(file.name + " loaded successfully.");
    };

    reader.onerror = () => {
      showStatus("Unable to read this file.", true);
    };

    reader.readAsText(file);
  }

  fileInput.addEventListener("change", () => {
    loadFile(fileInput.files[0]);
  });

  fileDropzone.addEventListener("dragover", event => {
    event.preventDefault();
    fileDropzone.classList.add("drag-over");
  });

  fileDropzone.addEventListener("dragleave", () => {
    fileDropzone.classList.remove("drag-over");
  });

  fileDropzone.addEventListener("drop", event => {
    event.preventDefault();
    fileDropzone.classList.remove("drag-over");
    loadFile(event.dataTransfer.files[0]);
  });

  fileDropzone.addEventListener("keydown", event => {
    if (event.target === fileDropzone && ["Enter", " "].includes(event.key)) {
      event.preventDefault();
      fileInput.click();
    }
  });

  fileDropzone.addEventListener("click", event => {
    if (event.target === fileDropzone) {
      fileInput.click();
    }
  });

  clearBtn.addEventListener("click", () => {
    inputText.value = "";
    fileInput.value = "";
    fileName.textContent = "TXT/CSV, up to 5 MB";
    currentFileType = "txt";
    highlightedViewActive = false;
    inputText.hidden = false;
    highlightedSource.hidden = true;
    toggleViewBtn.textContent = "Show Highlighted";
    processAll();
    showStatus("Text cleared.");
  });

  // ==========================================
  // 19. TOGGLE ORIGINAL TEXT HIGHLIGHTING
  // ==========================================

  toggleViewBtn.addEventListener("click", () => {
    highlightedViewActive = !highlightedViewActive;

    if (highlightedViewActive) {
      inputText.hidden = true;
      highlightedSource.hidden = false;

      toggleViewBtn.textContent = "Edit Raw Text";
    } else {
      inputText.hidden = false;
      highlightedSource.hidden = true;

      toggleViewBtn.textContent = "Show Highlighted";
    }
  });

  // ==========================================
  // 20. MODE CHANGE
  // ==========================================

  modeInputs.forEach(radio => {
    radio.addEventListener("change", () => {
      modeInputs.forEach(modeInput => {
        modeInput.closest("label").classList.toggle(
          "selected",
          modeInput.checked
        );
      });

      processAll();
    });
  });

  // ==========================================
  // 21. LIVE TEXT PROCESSING
  // ==========================================

  inputText.addEventListener("input", processAll);

  // ==========================================
  // 22. STATUS FEEDBACK
  // ==========================================

  function showStatus(message, isError = false) {
    let status = document.getElementById("statusMessage");

    if (!status) {
      status = document.createElement("p");
      status.id = "statusMessage";
      status.setAttribute("role", "status");

      document.querySelector(".header").appendChild(status);
    }

    status.textContent = message;
    status.classList.toggle("error", isError);
  }

  tabButtons.forEach(button => {
    button.addEventListener("click", () => {
      const activeTab = button.dataset.tab;

      workspacePanel.hidden = activeTab !== "workspace";
      securityPanel.hidden = activeTab !== "security";
      promptLogPanel.hidden = activeTab !== "promptLog";

      tabButtons.forEach(tab => {
        const selected = tab === button;
        tab.classList.toggle("active", selected);
        tab.setAttribute("aria-selected", String(selected));
      });
    });
  });

  function makeLuhnCandidate(prefix) {
    for (let digit = 0; digit <= 9; digit++) {
      const candidate = prefix + digit;

      if (luhnCheck(candidate)) {
        return candidate;
      }
    }

    throw new Error("Unable to create a synthetic Luhn test value.");
  }

  function runLocalSecurityTests() {
    const card19 = makeLuhnCandidate("999999999999999999");
    const testCases = [
      {
        name: "Detects a synthetic email",
        run: () => detectPII("demo@example.invalid").matches.some(match => match.type === "EMAIL")
      },
      {
        name: "Detects IPv4 and IPv6 documentation addresses",
        run: () => {
          const matches = detectPII(
            "192.0.2.1 2001:db8::1 ::ffff:192.0.2.1 2001:db8::zz"
          ).matches;
          return matches.length === 3 && matches.every(match => match.type === "IP");
        }
      },
      {
        name: "Detects synthetic Indian and international phone formats",
        run: () => detectPII("+91-90000 00000; +1 (202) 555-0100").counts.PHONE === 2
      },
      {
        name: "Detects PAN and structurally valid Aadhaar-like values",
        run: () => {
          const matches = detectPII("ABCDE1234F 2345 6789 0123").matches;
          return matches.some(match => match.type === "PAN") &&
            matches.some(match => match.type === "AADHAAR");
        }
      },
      {
        name: "Rejects Aadhaar-like values starting with 0 or 1",
        run: () => detectPII("1234 5678 9012").counts.AADHAAR === 0
      },
      {
        name: "Accepts a valid synthetic 19-digit Luhn card",
        run: () => detectPII(card19).counts.CARD === 1
      },
      {
        name: "Rejects invalid cards without treating them as phones",
        run: () => {
          const result = detectPII("4111 1111 1111 1119");
          return result.matches.length === 0 &&
            result.falsePositiveCount === 1 &&
            result.counts.PHONE === 0;
        }
      },
      {
        name: "Does not classify unprefixed 12-digit values as phones",
        run: () => detectPII("123456789012").counts.PHONE === 0
      },
      {
        name: "Switches full, partial, and pseudonym modes",
        run: () => {
          const match = detectPII("demo@example.invalid").matches;
          const full = createReplacements(match, "A").replacements[0].replacement;
          const partial = createReplacements(match, "B").replacements[0].replacement;
          const pseudonym = createReplacements(match, "C").replacements[0].replacement;
          return full === "[EMAIL_REDACTED]" &&
            partial === "d***@example.invalid" &&
            pseudonym === "USER_EMAIL_01";
        }
      },
      {
        name: "Reuses pseudonyms for repeated values",
        run: () => {
          const matches = detectPII("demo@example.invalid demo@example.invalid").matches;
          const result = createPseudonyms(matches);
          return result.replacements[0].replacement === result.replacements[1].replacement &&
            result.tokenDetails.get("USER_EMAIL_01").count === 2;
        }
      }
    ];

    const results = [];

    for (const testCase of testCases) {
      try {
        results.push({
          name: testCase.name,
          passed: Boolean(testCase.run()),
          error: ""
        });
      } catch (error) {
        results.push({
          name: testCase.name,
          passed: false,
          error: error instanceof Error ? error.message : String(error)
        });
      }
    }

    securityTestResults.replaceChildren();

    let passedCount = 0;

    for (const result of results) {
      const item = document.createElement("li");
      item.classList.toggle("failed", !result.passed);
      item.textContent = (result.passed ? "PASS: " : "FAIL: ") +
        result.name +
        (result.error ? " (" + result.error + ")" : "");
      securityTestResults.appendChild(item);

      if (result.passed) {
        passedCount++;
      }
    }

    securityTestSummary.textContent =
      passedCount + " of " + results.length + " security checks passed.";
    securityTestSummary.classList.toggle(
      "error",
      passedCount !== results.length
    );
  }

  runSecurityTestsBtn.addEventListener("click", runLocalSecurityTests);

  // ==========================================
  // 23. COPY SANITIZED TEXT
  // ==========================================

  async function copySanitizedText() {
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(sanitizedText);
      } else {
        const temporaryInput = document.createElement("textarea");

        temporaryInput.value = sanitizedText;
        temporaryInput.className = "clipboard-fallback";

        document.body.appendChild(temporaryInput);

        temporaryInput.select();

        const copied = document.execCommand("copy");

        temporaryInput.remove();

        if (!copied) {
          throw new Error("Copy command failed.");
        }
      }

      showStatus("Sanitized text copied successfully.");

      copyBtn.textContent = "Copied!";

      setTimeout(() => {
        copyBtn.textContent = "Copy Sanitized Text";
      }, 1500);

    } catch (error) {
      showStatus("Copy failed. Please select and copy the output manually.", true);

      copyBtn.textContent = "Copy Failed";

      setTimeout(() => {
        copyBtn.textContent = "Copy Sanitized Text";
      }, 1500);
    }
  }

  copyBtn.addEventListener("click", copySanitizedText);

  // ==========================================
  // 24. DOWNLOAD SANITIZED FILE
  // ==========================================

  function downloadSanitizedText() {
    const mimeType = currentFileType === "csv"
      ? "text/csv;charset=utf-8"
      : "text/plain;charset=utf-8";

    const blob = new Blob(
      ["\uFEFF", sanitizedText],
      { type: mimeType }
    );

    const url = URL.createObjectURL(blob);

    const link = document.createElement("a");

    link.href = url;

    link.download = currentFileType === "csv"
      ? "sanitized.csv"
      : "sanitized.txt";

    document.body.appendChild(link);

    link.click();

    link.remove();

    setTimeout(() => {
      URL.revokeObjectURL(url);
    }, 1000);

    showStatus("Sanitized file download started.");
  }

  downloadBtn.addEventListener("click", downloadSanitizedText);

  // ==========================================
  // 25. INITIAL APPLICATION SETUP
  // ==========================================

  mappingTable.hidden = true;

  highlightedSource.hidden = true;

  inputText.hidden = false;

  modeInputs.forEach(radio => {
    radio.closest("label").classList.toggle("selected", radio.checked);
  });

  processAll();

});
