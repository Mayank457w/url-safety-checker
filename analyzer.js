/**
 * ShieldCheck URL Safety & Phishing Analysis Engine
 * Scores URLs on a 1–10 safety scale (10 = Very Safe, 1 = Critical Risk)
 * and classifies threat type (Phishing, Credential Harvesting, Malware, Obfuscation, or Safe).
 */
(function (global) {
  "use strict";

  const BRAND_TARGETS = [
    { name: "PayPal", domain: "paypal.com", keywords: ["paypal", "paypa1", "paypai"] },
    { name: "Google", domain: "google.com", keywords: ["google", "g00gle", "googie", "gmail", "accounts-google"] },
    { name: "Microsoft", domain: "microsoft.com", keywords: ["microsoft", "micros0ft", "office365", "onedrive", "outlook", "live-login"] },
    { name: "Apple", domain: "apple.com", keywords: ["apple", "icloud", "appleid", "app1e"] },
    { name: "Amazon", domain: "amazon.com", keywords: ["amazon", "amaz0n", "aws-login"] },
    { name: "Netflix", domain: "netflix.com", keywords: ["netflix", "netf1ix"] },
    { name: "Meta / Facebook", domain: "facebook.com", keywords: ["facebook", "faceb00k", "fb-login", "meta-verify"] },
    { name: "Instagram", domain: "instagram.com", keywords: ["instagram", "1nstagram", "instagrarn"] },
    { name: "GitHub", domain: "github.com", keywords: ["github", "g1thub"] },
    { name: "Coinbase", domain: "coinbase.com", keywords: ["coinbase", "c0inbase"] },
    { name: "Binance", domain: "binance.com", keywords: ["binance", "b1nance"] },
    { name: "Chase", domain: "chase.com", keywords: ["chase", "jpmorgan"] },
    { name: "Bank of America", domain: "bankofamerica.com", keywords: ["bankofamerica", "bofa"] },
    { name: "Wells Fargo", domain: "wellsfargo.com", keywords: ["wellsfargo"] },
    { name: "Discord", domain: "discord.com", keywords: ["discord", "dlscord", "disc0rd"] },
    { name: "Steam", domain: "steampowered.com", keywords: ["steampowered", "steamcommunit"] },
    { name: "LinkedIn", domain: "linkedin.com", keywords: ["linkedin", "1inkedin"] },
    { name: "Dropbox", domain: "dropbox.com", keywords: ["dropbox", "dr0pbox"] },
    { name: "Adobe", domain: "adobe.com", keywords: ["adobe", "ad0be"] },
    { name: "DHL", domain: "dhl.com", keywords: ["dhl-track", "dhl-delivery"] },
    { name: "FedEx", domain: "fedex.com", keywords: ["fedex"] },
    { name: "Stripe", domain: "stripe.com", keywords: ["stripe"] }
  ];

  const HIGH_RISK_TLDS = new Set([
    "tk", "ml", "ga", "cf", "gq", "xyz", "top", "click", "loan", "work",
    "zip", "mov", "cam", "icu", "buzz", "surf", "rest", "fit", "support",
    "monster", "quest", "beauty", "hair", "skin"
  ]);

  const URL_SHORTENERS = new Set([
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "shorturl.at", "rb.gy", "tiny.cc", "soo.gd"
  ]);

  const PHISHING_KEYWORDS = [
    "login", "signin", "sign-in", "verify", "verification", "update", "secure",
    "security", "banking", "account", "confirm", "wallet", "recover", "suspended",
    "unlock", "authenticate", "billing", "invoice", "password", "credential", "webscr"
  ];

  const DANGEROUS_EXTENSIONS = [
    ".exe", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse",
    ".jar", ".msi", ".apk", ".iso", ".img", ".dll", ".hta", ".cpl"
  ];

  const REDIRECT_PARAMS = [
    "url", "redirect", "redirect_uri", "redirect_url", "next", "dest",
    "destination", "return", "return_to", "continue", "goto", "target", "u"
  ];

  function levenshtein(a, b) {
    const m = a.length;
    const n = b.length;
    const dp = Array.from({ length: m + 1 }, () => new Array(n + 1).fill(0));
    for (let i = 0; i <= m; i++) dp[i][0] = i;
    for (let j = 0; j <= n; j++) dp[0][j] = j;
    for (let i = 1; i <= m; i++) {
      for (let j = 1; j <= n; j++) {
        const cost = a[i - 1] === b[j - 1] ? 0 : 1;
        dp[i][j] = Math.min(
          dp[i - 1][j] + 1,
          dp[i][j - 1] + 1,
          dp[i - 1][j - 1] + cost
        );
      }
    }
    return dp[m][n];
  }

  function normalizeHomoglyphs(str) {
    return str
      .toLowerCase()
      .replace(/0/g, "o")
      .replace(/1/g, "l")
      .replace(/3/g, "e")
      .replace(/5/g, "s")
      .replace(/rn/g, "m")
      .replace(/vv/g, "w");
  }

  function shannonEntropy(str) {
    if (!str) return 0;
    const freq = {};
    for (const ch of str) {
      freq[ch] = (freq[ch] || 0) + 1;
    }
    let entropy = 0;
    const len = str.length;
    for (const ch in freq) {
      const p = freq[ch] / len;
      entropy -= p * Math.log2(p);
    }
    return entropy;
  }

  function isIPv4(host) {
    const parts = host.split(".");
    if (parts.length !== 4) return false;
    return parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) >= 0 && Number(p) <= 255);
  }

  function isIPv6(host) {
    return host.startsWith("[") && host.endsWith("]") && host.includes(":");
  }

  function extractDomainParts(hostname) {
    const clean = hostname.toLowerCase().replace(/\.$/, "");
    if (isIPv4(clean) || isIPv6(clean)) {
      return { subdomain: "", registeredDomain: clean, sld: clean, tld: "" };
    }
    const labels = clean.split(".").filter(Boolean);
    if (labels.length < 2) {
      return { subdomain: "", registeredDomain: clean, sld: clean, tld: "" };
    }
    const tld = labels[labels.length - 1];
    const sld = labels[labels.length - 2];
    const registeredDomain = `${sld}.${tld}`;
    const subdomain = labels.slice(0, -2).join(".");
    return { subdomain, registeredDomain, sld, tld };
  }

  function parseInputUrl(rawInput) {
    const trimmed = (rawInput || "").trim();
    if (!trimmed) {
      return { error: "Please enter a URL to analyze." };
    }

    const lower = trimmed.toLowerCase();
    if (lower.startsWith("javascript:") || lower.startsWith("data:") || lower.startsWith("vbscript:")) {
      return {
        isScriptScheme: true,
        scheme: lower.split(":")[0],
        raw: trimmed
      };
    }

    const hasScheme = /^[a-zA-Z][a-zA-Z\d+\-.]*:\/\//.test(trimmed);
    const candidate = hasScheme ? trimmed : `https://${trimmed}`;

    try {
      const parsed = new URL(candidate);
      if (!parsed.hostname) {
        return { error: "Could not extract a valid hostname from the URL." };
      }
      return { url: parsed, hadExplicitScheme: hasScheme, raw: trimmed };
    } catch {
      return { error: "Invalid URL format. Please check the syntax and try again." };
    }
  }

  function analyzeUrl(rawInput) {
    const parsedResult = parseInputUrl(rawInput);
    if (parsedResult.error) {
      return { valid: false, error: parsedResult.error };
    }

    const signals = [];
    let penalty = 0;
    const categoryWeights = {
      phishing: 0,
      credential: 0,
      malware: 0,
      obfuscation: 0,
      transport: 0
    };

    function addSignal(level, title, desc, points, category) {
      signals.push({ level, title, desc, points });
      if (points > 0) {
        penalty += points;
        if (category && categoryWeights[category] !== undefined) {
          categoryWeights[category] += points;
        }
      }
    }

    // Immediate critical check for script/data URIs
    if (parsedResult.isScriptScheme) {
      addSignal(
        "risk",
        `Dangerous URI Scheme (${parsedResult.scheme}:)`,
        "Executable or inline data URI schemes are commonly used in XSS, phishing payloads, and browser exploits.",
        9,
        "malware"
      );
      return {
        valid: true,
        rawUrl: parsedResult.raw,
        normalizedUrl: parsedResult.raw,
        score: 1,
        verdict: "Critical Risk",
        verdictClass: "badge-critical",
        threatCategory: "Malicious / Script Payload",
        threatSummary: "Inline executable URI scheme detected. Do not open or paste into a browser address bar.",
        anatomy: {
          protocol: `${parsedResult.scheme}:`,
          hostname: "(none)",
          subdomain: "(none)",
          registeredDomain: "(none)",
          tld: "(none)",
          port: "(default)",
          path: "(inline)",
          queryCount: 0
        },
        signals,
        counts: { risk: 1, warn: 0, pass: 0 },
        dnsHost: null
      };
    }

    const url = parsedResult.url;
    const protocol = url.protocol;
    const hostname = url.hostname.toLowerCase();
    const { subdomain, registeredDomain, sld, tld } = extractDomainParts(hostname);
    const fullPath = `${url.pathname}${url.search}${url.hash}`.toLowerCase();

    // 1. Protocol / Transport check
    if (protocol === "http:") {
      addSignal(
        "warn",
        "Unencrypted HTTP Connection",
        "Traffic is not encrypted with TLS/HTTPS. Credentials or sensitive data sent here can be intercepted.",
        1.5,
        "transport"
      );
    } else if (protocol === "https:") {
      addSignal(
        "pass",
        "HTTPS Encryption Present",
        "The URL uses HTTPS. Note that phishing sites also use HTTPS, so this alone does not guarantee legitimacy.",
        0
      );
    } else {
      addSignal(
        "warn",
        `Non-Standard Protocol (${protocol})`,
        "Unusual protocol for a standard web link.",
        2.0,
        "transport"
      );
    }

    // 2. Credential / @ Userinfo trick
    if (url.username || url.password || parsedResult.raw.includes("@")) {
      const beforeAt = parsedResult.raw.split("@")[0];
      addSignal(
        "risk",
        "Embedded Credentials / '@' Authority Trick",
        `Browsers ignore everything before '@' (${beforeAt}) and connect to '${hostname}'. This is a classic phishing obfuscation technique.`,
        4.5,
        "credential"
      );
    }

    // 3. Raw IP Address Host
    const ipHost = isIPv4(hostname) || isIPv6(hostname);
    if (ipHost) {
      addSignal(
        "risk",
        "Raw IP Address Instead of Domain Name",
        "Legitimate public services rarely ask users to visit raw IP addresses. Frequently used in phishing kits and malware C2 servers.",
        3.5,
        "phishing"
      );
    }

    // 4. Punycode / IDN Homograph
    if (hostname.includes("xn--")) {
      addSignal(
        "risk",
        "Punycode / Internationalized Domain (xn--)",
        "Contains Punycode encoding, which can be abused for homograph attacks using lookalike Unicode characters.",
        3.0,
        "phishing"
      );
    }

    // 5. URL Shortener
    if (URL_SHORTENERS.has(registeredDomain)) {
      addSignal(
        "warn",
        `URL Shortener Detected (${registeredDomain})`,
        "Shortened links hide the true destination. Expand or preview the target before trusting it.",
        2.5,
        "obfuscation"
      );
    }

    // 6. High-Risk TLD
    if (tld && HIGH_RISK_TLDS.has(tld)) {
      addSignal(
        "warn",
        `High-Abuse Top-Level Domain (.${tld})`,
        `The .${tld} TLD is frequently abused in phishing and spam campaigns due to low cost or lax registration.`,
        1.5,
        "phishing"
      );
    }

    // 7. Brand Impersonation & Typosquatting
    let brandMatched = false;
    if (!ipHost) {
      for (const brand of BRAND_TARGETS) {
        if (registeredDomain === brand.domain || hostname.endsWith(`.${brand.domain}`)) {
          addSignal(
            "pass",
            `Official ${brand.name} Domain`,
            `Hostname matches the legitimate ${brand.domain} domain.`,
            0
          );
          brandMatched = true;
          break;
        }

        // Check if brand keyword appears in subdomain or SLD of a different domain
        const keywordHit = brand.keywords.find(
          (kw) => hostname.includes(kw) || fullPath.includes(`/${kw}`)
        );
        if (keywordHit) {
          addSignal(
            "risk",
            `Possible ${brand.name} Impersonation`,
            `References '${keywordHit}' while the registered domain is '${registeredDomain}' instead of '${brand.domain}'.`,
            4.0,
            "phishing"
          );
          brandMatched = true;
          break;
        }

        // Levenshtein & homoglyph check against brand SLD
        const brandSld = brand.domain.split(".")[0];
        const normSld = normalizeHomoglyphs(sld);
        const distRaw = levenshtein(sld, brandSld);
        const distNorm = levenshtein(normSld, brandSld);
        if (
          sld !== brandSld &&
          brandSld.length >= 5 &&
          (distRaw === 1 || (distNorm <= 1 && normSld !== sld))
        ) {
          addSignal(
            "risk",
            `Typosquatting / Lookalike of ${brand.name}`,
            `Domain '${registeredDomain}' is visually/lexically very close to '${brand.domain}'.`,
            4.2,
            "phishing"
          );
          brandMatched = true;
          break;
        }
      }
    }

    // 8. Phishing / Credential Keywords in URL
    const matchedKeywords = PHISHING_KEYWORDS.filter(
      (kw) => hostname.includes(kw) || url.pathname.toLowerCase().includes(kw)
    );
    if (matchedKeywords.length > 0 && !brandMatched) {
      const pts = matchedKeywords.length >= 2 ? 2.0 : 1.0;
      addSignal(
        matchedKeywords.length >= 2 ? "warn" : "warn",
        "Sensitive Account / Auth Keywords in URL",
        `Found credential-related terms (${matchedKeywords.slice(0, 4).join(", ")}). Verify the domain owner before entering credentials.`,
        pts,
        "credential"
      );
    } else if (matchedKeywords.length >= 2 && penalty > 0) {
      addSignal(
        "risk",
        "Multiple Deceptive Auth Keywords Combined with Risk Signals",
        `Terms (${matchedKeywords.slice(0, 4).join(", ")}) appear alongside other suspicious indicators.`,
        1.5,
        "phishing"
      );
    }

    // 9. Structural Anomalies (Subdomains, Hyphens, Length, Port, Entropy)
    const dotCount = (hostname.match(/\./g) || []).length;
    if (!ipHost && dotCount >= 4) {
      addSignal(
        "warn",
        `Excessive Subdomains (${dotCount + 1} levels)`,
        "Deeply nested subdomains are often used to push the real domain out of view on mobile screens.",
        1.5,
        "obfuscation"
      );
    }

    const hyphenCount = (registeredDomain.match(/-/g) || []).length;
    if (hyphenCount >= 2) {
      addSignal(
        "warn",
        `Multiple Hyphens in Domain (${hyphenCount})`,
        "Legitimate brands rarely use multiple hyphens in their primary domain name.",
        1.2,
        "phishing"
      );
    }

    if (parsedResult.raw.length > 100) {
      addSignal(
        "warn",
        `Unusually Long URL (${parsedResult.raw.length} chars)`,
        "Long URLs can be used to obscure parameters, tracking tokens, or redirect targets.",
        1.0,
        "obfuscation"
      );
    }

    if (url.port && url.port !== "80" && url.port !== "443") {
      addSignal(
        "warn",
        `Non-Standard Port (:${url.port})`,
        "Public websites typically serve over standard ports 80 or 443. Custom ports may indicate staging, proxies, or malicious hosting.",
        1.5,
        "transport"
      );
    }

    const sldEntropy = shannonEntropy(sld);
    if (!ipHost && sld.length >= 12 && sldEntropy >= 3.6) {
      addSignal(
        "warn",
        "High Randomness in Domain Name",
        `Domain label '${sld}' has high character entropy (${sldEntropy.toFixed(2)}), resembling auto-generated (DGA) domains.`,
        1.5,
        "obfuscation"
      );
    }

    // 10. Dangerous File Extensions
    const lowerPath = url.pathname.toLowerCase();
    const badExt = DANGEROUS_EXTENSIONS.find((ext) => lowerPath.endsWith(ext));
    if (badExt) {
      addSignal(
        "risk",
        `Executable / High-Risk File Extension (${badExt})`,
        `Direct link to a '${badExt}' file. Downloading and running executables from untrusted links poses severe malware risk.`,
        4.0,
        "malware"
      );
    }

    // 11. Open Redirect Parameters
    const redirectHits = [];
    for (const [k, v] of url.searchParams.entries()) {
      if (REDIRECT_PARAMS.includes(k.toLowerCase()) && /^https?:\/\//i.test(v)) {
        redirectHits.push(k);
      }
    }
    if (redirectHits.length > 0) {
      addSignal(
        "warn",
        "Nested Redirect URL in Query Parameters",
        `Parameter(s) '${redirectHits.join(", ")}' contain an external URL, which can be abused for open-redirect phishing.`,
        1.8,
        "obfuscation"
      );
    }

    // 12. Positive baseline check if clean
    if (penalty === 0) {
      addSignal(
        "pass",
        "Clean Domain & URL Structure",
        "No typosquatting, suspicious TLDs, obfuscation tricks, or dangerous payloads were detected.",
        0
      );
    }

    // Compute final 1–10 score
    const rawScore = Math.max(1, Math.min(10, Math.round(10 - penalty)));

    // Determine verdict badge
    let verdict, verdictClass;
    if (rawScore >= 8) {
      verdict = "Safe";
      verdictClass = "badge-safe";
    } else if (rawScore >= 5) {
      verdict = "Suspicious";
      verdictClass = "badge-warn";
    } else if (rawScore >= 3) {
      verdict = "High Risk";
      verdictClass = "badge-high";
    } else {
      verdict = "Critical Risk";
      verdictClass = "badge-critical";
    }

    // Classify threat type ("is it phishing or something else?")
    let threatCategory = "Legitimate / Low-Risk URL";
    let threatSummary = "No significant phishing or malware indicators found. Standard browsing caution still applies.";

    if (rawScore <= 7) {
      const topCat = Object.entries(categoryWeights).sort((a, b) => b[1] - a[1])[0];
      const [catName, catScore] = topCat;

      if (catName === "malware" && catScore > 0) {
        threatCategory = "Malware / Unwanted Payload Risk";
        threatSummary = "The URL points to a potentially dangerous executable or script payload.";
      } else if (catName === "phishing" && catScore > 0) {
        threatCategory = rawScore <= 4 ? "Likely Phishing Website" : "Potential Phishing / Lookalike";
        threatSummary = "Shows signs of brand impersonation, typosquatting, or deceptive hosting commonly used in phishing.";
      } else if (catName === "credential" && catScore > 0) {
        threatCategory = rawScore <= 4 ? "Credential Harvesting / Deceptive Auth" : "Suspicious Login / Auth Page";
        threatSummary = "Contains authentication spoofing tricks or sensitive login keywords on an unverified host.";
      } else if (catName === "obfuscation" && catScore > 0) {
        threatCategory = "Obfuscated / Redirect / Shortener Risk";
        threatSummary = "The true destination is masked via a URL shortener, nested redirect, or unusual structure.";
      } else {
        threatCategory = "Insecure Transport / Configuration Risk";
        threatSummary = "Uses unencrypted HTTP or non-standard ports, making traffic vulnerable to interception.";
      }
    }

    const counts = {
      risk: signals.filter((s) => s.level === "risk").length,
      warn: signals.filter((s) => s.level === "warn").length,
      pass: signals.filter((s) => s.level === "pass").length
    };

    return {
      valid: true,
      rawUrl: parsedResult.raw,
      normalizedUrl: url.href,
      score: rawScore,
      verdict,
      verdictClass,
      threatCategory,
      threatSummary,
      anatomy: {
        protocol: protocol,
        hostname: hostname,
        subdomain: subdomain || "(none)",
        registeredDomain: registeredDomain,
        tld: tld ? `.${tld}` : "(none)",
        port: url.port || "(default)",
        path: url.pathname || "/",
        queryCount: Array.from(url.searchParams.keys()).length
      },
      signals,
      counts,
      dnsHost: ipHost ? null : hostname
    };
  }

  global.ShieldAnalyzer = { analyzeUrl };
})(window);
