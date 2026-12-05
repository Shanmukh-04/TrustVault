package com.trustvault.audit;

/**
 * Result of walking the whole chain. When {@code valid} is false, {@code brokenAtSeq} is the
 * first row that does not check out and {@code problem} says why.
 */
public record ChainVerification(boolean valid, long entriesChecked, Long brokenAtSeq, String problem) {

    static ChainVerification ok(long checked) {
        return new ChainVerification(true, checked, null, null);
    }

    static ChainVerification broken(long checked, Long seq, String problem) {
        return new ChainVerification(false, checked, seq, problem);
    }
}
