//TGCCHECK JOB (TGC001),'TGC-MAC LIBRARY CHECK',
//             CLASS=A,MSGCLASS=X,NOTIFY=&SYSUID
//*=====================================================================
//* JOB:      TGCCHECK — MACOS ~/Library OWNERSHIP & QUARANTINE CHECK
//* PROGRAM:  TGC-MAC (y2026.1 SV v0.00.1 / 0.1.0)
//* RETURN CODES:
//*   RC = 00 : CLEAN RUN; ZERO DANGLING REFERENCES FOUND
//*   RC = 04 : WARNING; DANGLING REFERENCES DETECTED / QUARANTINED
//*   RC = 08 : PARTIAL ERROR; PERMISSION DENIED OR UNREADABLE PLIST
//*   RC = 12 : SEVERE ERROR; LEDGER.DAT CORRUPTION OR WRITE FAILURE
//*=====================================================================
//STEP01   EXEC PGM=TGC,PARM='CHECK --NO-COLOR'
//LEDGER   DD   PATH='$HOME/Library/Application Support/tgc/ledger.dat',
//              PATHOPTS=(ORDWR,OCREAT)
//IGNORE   DD   PATH='$HOME/Library/Application Support/tgc/ignore.dat',
//              PATHOPTS=(ORDONLY)
//SYSPRINT DD   SYSOUT=*
//*
//* MACOS SHELL INVOCATION EQUIVALENT:
//*   TGC_DD_LEDGER="$HOME/Library/Application Support/tgc/ledger.dat" \
//*   TGC_DD_IGNORE="$HOME/Library/Application Support/tgc/ignore.dat" \
//*     tgc check --no-color
//*
