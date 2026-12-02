//TGCSWEEP JOB (TGC002),'TGC-MAC QUARANTINE SWEEP',
//             CLASS=A,MSGCLASS=X,NOTIFY=&SYSUID
//*=====================================================================
//* JOB:      TGCSWEEP — TWO-STEP SAFE GARBAGE COLLECTION SWEEP
//* PROGRAM:  TGC-MAC (y2026.1 SV v0.00.1 / 0.1.0)
//* NOTES:    STEP01 RUNS IN SAFE --DRY-RUN MODE BY DEFAULT.
//*           UNCOMMENT STEP02 ONLY WHEN READY TO STAGE & DROP ITEMS
//*           WHOSE 30-HOUR (108,000 SEC) QUARANTINE TTL HAS EXPIRED.
//*=====================================================================
//STEP01   EXEC PGM=TGC,PARM='SWEEP --NO-COLOR'
//LEDGER   DD   PATH='$HOME/Library/Application Support/tgc/ledger.dat',
//              PATHOPTS=(ORDONLY)
//IGNORE   DD   PATH='$HOME/Library/Application Support/tgc/ignore.dat',
//              PATHOPTS=(ORDONLY)
//AUDITLOG DD   PATH='$HOME/Library/Application Support/tgc/audit.log',
//              PATHOPTS=(OWRONLY,OCREAT,OAPPEND)
//SYSPRINT DD   SYSOUT=*
//*---------------------------------------------------------------------
//* STEP02: DESTRUCTIVE DROP (COMMENTED FOR SAFETY — REMOVE //* TO RUN)
//*---------------------------------------------------------------------
//*STEP02   EXEC PGM=TGC,PARM='SWEEP --EXECUTE --NO-COLOR',
//*              COND=(4,LT,STEP01)
//*LEDGER   DD   PATH='$HOME/Library/Application Support/tgc/ledger.dat',
//*              PATHOPTS=(ORDWR)
//*IGNORE   DD   PATH='$HOME/Library/Application Support/tgc/ignore.dat',
//*              PATHOPTS=(ORDONLY)
//*AUDITLOG DD   PATH='$HOME/Library/Application Support/tgc/audit.log',
//*              PATHOPTS=(OWRONLY,OCREAT,OAPPEND)
//*SYSPRINT DD   SYSOUT=*
//*
