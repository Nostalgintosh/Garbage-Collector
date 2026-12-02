//TGCCHECK JOB (TGC001),'TGC LIBRARY CHECK',
//             CLASS=A,MSGCLASS=X,NOTIFY=&SYSUID
//*=====================================================================
//* JOB:      TGCCHECK — MACOS ~/Library OWNERSHIP & QUARANTINE CHECK
//* VERSION:  y2026.1 SV v0.00.1
//* PROGRAM:  TGC (THE GARBAGE COLLECTOR — RUST ZERO-DEPENDENCY BINARY)
//* NOTES:    READ-ONLY SCAN OF ~/Library. UPDATES QUARANTINE LEDGER
//*           WITH 30-HOUR (108,000 SEC) DROP TTL FOR DANGLING REFS.
//*           RC=0000: CLEAN | RC=0004: DANGLING FOUND | RC=0008: ERROR
//*=====================================================================
//STEP01   EXEC PGM=TGC,PARM='CHECK --NO-COLOR'
//LEDGER   DD   PATH='$HOME/Library/Application Support/tgc/ledger.tsv',
//              PATHOPTS=(ORDWR,OCREAT)
//SYSOUT   DD   SYSOUT=*
//SYSPRINT DD   SYSOUT=*
//*
//* MACOS SHELL INVOCATION EQUIVALENT:
//*   TGC_DD_LEDGER="$HOME/Library/Application Support/tgc/ledger.tsv" \
//*     tgc check --no-color
//*
