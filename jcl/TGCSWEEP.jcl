//TGCSWEEP JOB (TGC002),'TGC QUARANTINE SWEEP',
//             CLASS=A,MSGCLASS=X,NOTIFY=&SYSUID
//*=====================================================================
//* JOB:      TGCSWEEP — TWO-STEP SAFE GARBAGE COLLECTION SWEEP
//* VERSION:  y2026.1 SV v0.00.1
//* NOTES:    STEP01 RUNS IN SAFE --DRY-RUN MODE BY DEFAULT.
//*           UNCOMMENT STEP02 ONLY WHEN READY TO STAGE & DROP ITEMS
//*           WHOSE 30-HOUR (108,000 SEC) QUARANTINE TTL HAS EXPIRED.
//*=====================================================================
//STEP01   EXEC PGM=TGC,PARM='SWEEP --NO-COLOR'
//LEDGER   DD   PATH='$HOME/Library/Application Support/tgc/ledger.tsv',
//              PATHOPTS=(ORDONLY)
//AUDITLOG DD   PATH='$HOME/Library/Application Support/tgc/audit.log',
//              PATHOPTS=(OWRONLY,OCREAT,OAPPEND)
//SYSOUT   DD   SYSOUT=*
//*---------------------------------------------------------------------
//* STEP02: DESTRUCTIVE DROP (COMMENTED FOR SAFETY — REMOVE //* TO RUN)
//*---------------------------------------------------------------------
//*STEP02   EXEC PGM=TGC,PARM='SWEEP --EXECUTE --NO-COLOR',
//*              COND=(4,LT,STEP01)
//*LEDGER   DD   PATH='$HOME/Library/Application Support/tgc/ledger.tsv',
//*              PATHOPTS=(ORDWR)
//*AUDITLOG DD   PATH='$HOME/Library/Application Support/tgc/audit.log',
//*              PATHOPTS=(OWRONLY,OCREAT,OAPPEND)
//*SYSOUT   DD   SYSOUT=*
//*
