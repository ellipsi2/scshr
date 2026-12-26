#pragma once
// Resource identifiers for scshr.rc (launcher dialogs, icon, manifest).

#define IDI_APP                     101

#define IDD_SETUP                   200
#define IDD_CONNECT                 201
#define IDD_OPTIONS                 202
#define IDD_PASSWORD                203
#define IDD_RECONNECT               204

// ── setup wizard ──────────────────────────────────────────────────────────
#define IDC_SETUP_INTRO            1000
#define IDC_SETUP_HOST_LBL         1001
#define IDC_SETUP_HOST             1002
#define IDC_SETUP_USER_LBL         1003
#define IDC_SETUP_USER             1004
#define IDC_SETUP_PASS_LBL         1005
#define IDC_SETUP_PASS             1006
#define IDC_SETUP_ADVANCED         1007
#define IDC_SETUP_PORT_LBL         1008
#define IDC_SETUP_PORT             1009
#define IDC_SETUP_ENDPOINT_LBL     1010
#define IDC_SETUP_ENDPOINT         1011
#define IDC_SETUP_PROGRESS         1012
#define IDC_SETUP_STATUS           1013
#define IDC_SETUP_LOG              1014
#define IDC_SETUP_SSH_PORT_LBL     1015
#define IDC_SETUP_SSH_PORT         1016
#define IDC_SETUP_TITLE            1017
#define IDC_SETUP_SUBTITLE         1018
#define IDC_SETUP_LIST             1019
#define IDC_SETUP_LIST_EMPTY       1020
#define IDC_SETUP_ADDR_LINK        1021
#define IDC_SETUP_REUSE            1022
#define IDC_SETUP_FOOT             1023
#define IDC_SETUP_DETAILS_LINK     1024
#define IDC_SETUP_NEXT_GROUP       1025
#define IDC_SETUP_SHORTCUT         1026
#define IDC_SETUP_AUTOCONNECT      1027
#define IDC_SETUP_OPENING          1028
#define IDC_SETUP_WARN             1029
#define IDC_SETUP_RULE             1030

// ── connect page ──────────────────────────────────────────────────────────
#define IDC_CONN_MAC               1100
#define IDC_CONN_STATUS            1101
#define IDC_CONN_CHECK             1102
#define IDC_CONN_USER_LBL          1103
#define IDC_CONN_USER              1104
#define IDC_CONN_PASS_LBL          1105
#define IDC_CONN_PASS              1106
#define IDC_CONN_REMEMBER          1107
#define IDC_CONN_SETUP_AGAIN       1108
#define IDC_CONN_OPTIONS           1109
#define IDC_CONN_REMOVE            1110
#define IDC_CONN_MENU              1111
#define IDC_CONN_AS                1112
#define IDC_CONN_AUTO              1113
#define IDC_CONN_ICON              1114
#define IDC_CONN_PROBLEM           1115
#define IDC_CONN_SHORTCUT          1116   // menu command: add / remove the desktop shortcut

// ── options ───────────────────────────────────────────────────────────────
#define IDC_OPT_AUDIO              1200
#define IDC_OPT_DISPLAY_LBL        1201
#define IDC_OPT_DISPLAY            1202
#define IDC_OPT_SESSION_LBL        1203
#define IDC_OPT_SEPARATE           1204
#define IDC_OPT_SHARED             1205
#define IDC_OPT_LANGUAGE_LBL       1206
#define IDC_OPT_LANGUAGE           1207
#ifndef IDC_STATIC
#define IDC_STATIC                 -1
#endif

// ── password prompt ───────────────────────────────────────────────────────
#define IDC_PWD_TEXT               1300
#define IDC_PWD_EDIT               1301

// ── reconnect panel (over the session window) ─────────────────────────────
#define IDC_RC_TITLE               1400
#define IDC_RC_TEXT                1401
#define IDC_RC_PROGRESS            1402
#define IDC_RC_TRY                 1403
