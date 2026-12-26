/* Only the ARM simulation includes this guard. No USB commands are sent.
 * Mode 0: original NEXT644. Mode 1: require an IN *currently* submitted.
 * Mode 2: fixed 500 ms, no evidence of an outstanding read required.
 * The 1 s guard is evaluated at pump boundaries, not by an independent timer. */
#ifndef OFFLINE645
#error "offline gate only"
#endif
U peerWait=1,fallback=1;
if (cfg.gate) {
    peerWait = cfg.gate == 1 ? (pending && !writing) : (now - readyAt >= 500);
    fallback = now - readyAt >= 1000;
}
