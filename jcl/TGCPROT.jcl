//TGCPROT  JOB (TGC003),'TGC-MAC STATIC PIN',
//             CLASS=A,MSGCLASS=X,NOTIFY=&SYSUID
//*=====================================================================
//* JOB:      TGCPROT — PIN A BUNDLE ID OR PATH WITH 'STATIC LIFETIME
//* PROGRAM:  TGC-MAC (y2026.1 SV v0.00.1 / 0.1.0)
//*=====================================================================
//STEP01   EXEC PGM=TGC,PARM='PROTECT --LIST --NO-COLOR'
//LEDGER   DD   PATH='$HOME/Library/Application Support/tgc/ledger.dat',
//              PATHOPTS=(ORDWR,OCREAT)
//IGNORE   DD   PATH='$HOME/Library/Application Support/tgc/ignore.dat',
//              PATHOPTS=(ORDONLY)
//SYSPRINT DD   SYSOUT=*
//*
