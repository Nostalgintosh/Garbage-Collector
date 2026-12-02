//TGCPROT  JOB (TGC003),'TGC STATIC PIN',
//             CLASS=A,MSGCLASS=X,NOTIFY=&SYSUID
//*=====================================================================
//* JOB:      TGCPROT — PIN A BUNDLE ID OR PATH WITH 'STATIC LIFETIME
//* VERSION:  y2026.1 SV v0.00.1
//*=====================================================================
//STEP01   EXEC PGM=TGC,PARM='PROTECT --LIST --NO-COLOR'
//LEDGER   DD   PATH='$HOME/Library/Application Support/tgc/ledger.tsv',
//              PATHOPTS=(ORDWR,OCREAT)
//SYSOUT   DD   SYSOUT=*
//*
