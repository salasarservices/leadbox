# Security Advisory Impact Assessment — LeadBox

**Subject:** Multiple Vulnerabilities in MongoDB Products (CERT-In, Severity: CRITICAL)
**Application assessed:** LeadBox (internal lead management application)
**Assessed by:** Salasar Services — Digital
**Date of assessment:** 20 August 2026
**Overall verdict:** Not exposed to action-requiring items. No code or dependency changes required.

---

## 1. Summary

The CERT-In advisory lists seven affected MongoDB products. After reviewing the LeadBox
codebase and dependencies, **six of the seven do not apply to LeadBox at all**, and the
seventh (MongoDB Server) is a MongoDB-managed component under our hosting model. No
remediation work is required on the application side.

## 2. LeadBox technology stack (as relevant to the advisory)

| Component | Detail |
|---|---|
| Application runtime | Python + Streamlit |
| MongoDB client library | **PyMongo** `>=4.6,<5` |
| DNS/SRV resolution | `dnspython >=2.4,<3` (indicates a managed cluster / SRV connection string) |
| Database | MongoDB (managed cluster) |

LeadBox does **not** use the MongoDB Node.js driver, Schema Builder CLI, BI Connector
ODBC Driver, or Atlas SQL ODBC Driver.

## 3. Item-by-item assessment

| Affected product (advisory) | Used by LeadBox? | Assessment |
|---|---|---|
| MongoDB Server 7.0 / 8.0 / 8.3 | Indirectly (the database) | Managed by MongoDB under our hosting model; server patching (7.0.40 / 8.0.29 / 8.3.8) is applied by the provider. See Section 4. |
| MongoDB Driver 4.11.0 → prior to 5.9.2 | No | This version line refers to the **MongoDB Node.js driver**. LeadBox uses **PyMongo**, a separate product with independent versioning. **Not applicable.** |
| Schema Builder CLI 1.0.0 → prior to 1.2.1 | No | Not installed or used. **Not applicable.** |
| BI Connector ODBC Driver 1.0.0 → prior to 1.4.9 | No | Not installed or used. **Not applicable.** |
| Atlas SQL ODBC Driver 1.0.0 → prior to 2.0.9 | No | Not installed or used. **Not applicable.** |

## 4. MongoDB Server note

LeadBox connects to a managed MongoDB cluster (evidenced by the SRV-based connection
model). Under this hosting model, the database server is patched by the provider, and the
fixed server builds referenced in the advisory are applied without application-side action.

**Confirmation step performed / to perform:** Verify the current cluster version in the
provider dashboard to confirm it is at or above the fixed release for its major line.

## 5. Actions taken and recommendations

1. **No code changes required.** None of the driver/CLI/ODBC products in the advisory are
   part of LeadBox.
2. **Confirm managed cluster version** in the provider dashboard (routine check).
3. **Dependency hygiene (preventive, not advisory-driven):** keep PyMongo current within
   the pinned `4.x` line as part of the periodic CVE review already noted in project
   documentation.

## 6. Conclusion

LeadBox is **not affected** by the driver, CLI, and ODBC vulnerabilities in this advisory,
as those products are not part of its stack. The MongoDB Server component is covered by the
managed-hosting provider. No remediation is required on the LeadBox application.
