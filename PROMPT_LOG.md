
# PII Data Sanitization Web Application
## PROMPT_LOG.md

## 1. Project Overview

This project is a 100% client-side Personally Identifiable Information (PII) Data Sanitization Web Application.

It detects sensitive information in text and replaces it with masked values or pseudonyms.

The application is built using:
- HTML5
- CSS3
- Vanilla JavaScript
- Browser File API
- Browser Clipboard API
- Blob API for file downloads

No backend, external API, database, framework, or third-party library is required.

All text processing happens locally in the user's browser.

---

## 2. PII Categories Supported

The application detects six categories:

| Category | Detection |
|---|---|
| Email | Email addresses |
| Phone | Indian 10-digit and explicit international formats |
| IP | Valid IPv4 and IPv6 addresses |
| PAN | Indian PAN format |
| Aadhaar | 12 digits in groups of four, structurally starting from 2–9 |
| Credit Card | 13–19 digits with optional spaces or hyphens |

### Detection Patterns

**Email**
- Detects common email address formats.
- Supports letters, numbers, dots, underscores, and common email symbols.

**Phone**
- Detects Indian 10-digit numbers and +91-prefixed numbers.
- Supports explicitly country-prefixed international numbers and common formatted NANP numbers.
- Does not classify unprefixed 12- or 16-digit runs as phone numbers.

**IP**
- Detects IPv4 addresses whose octets are between 0 and 255.
- Detects and validates IPv6 addresses using the browser URL parser.

**PAN**
- Uses the format of five uppercase letters, four digits, and one uppercase letter.

**Aadhaar**
- Detects synthetic 12-digit Aadhaar-like values that do not start with 0 or 1.
- Supports spaces and hyphens between groups of four digits.

**Credit Card**
- Detects 13–19 digit candidates.
- Supports spaces and hyphens.
- Every candidate must pass Luhn validation before redaction.

---

## 3. Credit Card Validation

The application implements the Luhn checksum algorithm.

Validation process:
1. Read the candidate number from right to left.
2. Double every second digit.
3. Subtract 9 from doubled values greater than 9.
4. Add all resulting digits.
5. Check whether the total is divisible by 10.

If validation succeeds, the candidate is treated as a credit card.

If validation fails:
- The candidate remains unchanged.
- It is not redacted.
- The false-positive counter increases.

This helps prevent ordinary tracking numbers and other invalid numeric sequences from being incorrectly treated as credit cards.

---

## 4. Redaction Modes

The application provides three modes.

### Mode A: Full Masking

Replaces detected PII with category-specific tags.

Examples:

- `[EMAIL_REDACTED]`
- `[PHONE_REDACTED]`
- `[IP_REDACTED]`
- `[PAN_REDACTED]`
- `[AADHAAR_REDACTED]`
- `[CARD_REDACTED]`

### Mode B: Partial Masking

Reveals limited information while masking sensitive characters.

Rules:

- Email: first username character and complete domain remain visible.
- Phone: last four digits remain visible.
- Credit card: last four digits remain visible.
- Aadhaar: last four digits remain visible.
- PAN: first two letters and final character remain visible.
- IPv4: first two octets remain visible.

Original spaces and hyphens are preserved where applicable.

### Mode C: Deterministic Pseudonymization

Replaces detected values with consistent tokens.

Example:

- `USER_EMAIL_01`
- `PHONE_01`
- `IP_01`
- `PAN_01`
- `AADHAAR_01`
- `CARD_01`

Repeated occurrences of the same value within a document use the same token.

A mapping table displays:
- Token
- PII category
- Number of occurrences

The mapping table does not need to expose the original sensitive values.

---

## 5. User Interface

The dashboard contains:

### Input Panel
- Text input area
- File upload
- Sample text loader
- Original-text highlighting option

### Output Panel
- Live sanitized output
- Category-based highlighting
- Copy button
- Download button

### Audit Dashboard
Displays:
- Total detected PII
- Email count
- Phone count
- IP address count (IPv4 and IPv6)
- PAN count
- Aadhaar count
- Credit card count
- Luhn false-positive count

### Responsive Design
The interface uses a dark slate theme and responsive CSS layouts.

It supports desktop, tablet, and mobile screen sizes.

---

## 6. File Handling

Supported input formats:

- `.txt`
- `.csv`

The browser FileReader API reads uploaded files locally.
Uploads are limited to 5 MB and checked against their extension and MIME type.
Files can also be dropped onto the file picker area.

The Blob API creates downloadable sanitized files.

The exported file retains the appropriate extension:
- `sanitized.txt`
- `sanitized.csv`

The original input is not overwritten.

---

## 7. Privacy and Security

The application is designed to process data entirely in the browser.

Privacy considerations:

- No server-side processing.
- No external API calls.
- No database storage.
- No automatic upload of user documents.
- No third-party JavaScript dependencies.
- User-provided text is rendered safely to prevent HTML injection.
- Original input is kept separate from sanitized output.
- A Content Security Policy disables outbound connections with `connect-src 'none'`.
- The in-app security test runner uses synthetic sample values only.

**Important limitation:** This application uses pattern-based detection. It cannot guarantee detection of every possible PII format or context. Users should review sanitized output before sharing sensitive documents.

Pseudonymization is not encryption or irreversible anonymization. It should not be treated as a substitute for a complete privacy-security assessment.

---

## 8. Testing Checklist

Use the following checklist when testing the application.

### Detection
- [ ] Detect an email address.
- [ ] Detect a phone number.
- [ ] Detect an IPv4 address.
- [ ] Detect an IPv6 address.
- [ ] Detect a PAN-like value.
- [ ] Detect a 12-digit Aadhaar-like value.
- [ ] Detect a valid credit card candidate.
- [ ] Accept a valid 19-digit Luhn candidate.
- [ ] Reject unprefixed 12- and 16-digit phone-like values.

### Luhn Validation
- [ ] Valid card numbers are redacted.
- [ ] Invalid card-like numbers remain unchanged.
- [ ] False-positive counter increases for invalid candidates.
- [ ] Invalid card candidates are not partially redacted as phone numbers.

### Redaction Modes
- [ ] Full masking works.
- [ ] Partial masking works.
- [ ] Pseudonymization works.
- [ ] Repeated values receive consistent pseudonyms.
- [ ] Mapping table shows occurrence counts.

### File Handling
- [ ] Upload a TXT file.
- [ ] Upload a CSV file.
- [ ] Download sanitized TXT output.
- [ ] Download sanitized CSV output.
- [ ] Copy sanitized output.

### Interface
- [ ] Live processing works while typing.
- [ ] Audit counters update correctly.
- [ ] Highlighted source view works.
- [ ] Layout works on mobile screens.
- [ ] Special HTML characters are displayed safely.
- [ ] Drag/drop accepts supported TXT and CSV files up to 5 MB.
- [ ] Prompt Log and local security test tabs work without network access.

---

## 9. Project Structure

```text
pii-sanitizer/
│
├── index.html
├── style.css
├── app.js
└── PROMPT_LOG.md
```

### File Responsibilities

| File | Responsibility |
|---|---|
| index.html | Application structure |
| style.css | Visual design and responsiveness |
| app.js | Detection, validation, masking, pseudonymization, and file handling |
| PROMPT_LOG.md | Project documentation and testing checklist |

---

## 10. Final Objective

Build a privacy-focused, client-side PII sanitization tool that can identify common sensitive information, validate credit card candidates, apply multiple redaction strategies, and export sanitized documents without sending the user's data to a server.
