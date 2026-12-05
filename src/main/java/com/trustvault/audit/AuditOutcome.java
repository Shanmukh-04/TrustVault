package com.trustvault.audit;

/** Whether the audited action went through or was refused by an authorisation check. */
public enum AuditOutcome {
    SUCCESS,
    DENIED
}
