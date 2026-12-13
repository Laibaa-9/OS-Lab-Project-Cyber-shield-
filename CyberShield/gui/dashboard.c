/*
 * CyberShield - Module 5: Dashboard (Feature 7)
 * File   : dashboard.c
 * Purpose: Native GTK3 dashboard. The monitor (running as root) publishes
 *          events to the FIFO /tmp/cybershield.fifo; this program (running as a
 *          normal user) reads them and presents the live security state:
 *            - statistics cards
 *            - the list of USB devices with their security decision
 *            - a details panel for the selected device (identification,
 *              storage, protection and scan results)
 *            - the activity log and an alert banner
 *
 * OS concepts: named pipe (FIFO) IPC, non-blocking I/O, event-driven main loop
 *              (the FIFO descriptor is watched by the GLib main loop, so no
 *              extra thread is needed), advisory file locking (single instance).
 *
 * Usage:
 *   ./build/cybershield-gui              live mode (reads the FIFO)
 *   ./build/cybershield-gui --demo       demonstration with simulated events
 *   ./build/cybershield-gui --fifo PATH  custom FIFO path
 */
#include <errno.h>
#include <fcntl.h>
#include <glib-unix.h>
#include <gtk/gtk.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "event_parser.h"

#define CS_FIFO_DEFAULT  "/tmp/cybershield.fifo"
#define MAX_ACTIVITY     500
#define MAX_DEVICES      64
#define BANNER_SECONDS   7

enum { DEV_PORT, DEV_NAME, DEV_VIDPID, DEV_STATUS, DEV_BG, DEV_FG, DEV_COLS };
enum { ACT_TIME, ACT_EVENT, ACT_DETAIL, ACT_FG, ACT_COLS };

/* Rows of the details panel */
enum {
    D_NAME, D_MANUFACTURER, D_PORT, D_VIDPID, D_SERIAL, D_CLASS, D_INTERFACES, D_SPEED,
    D_CONNECTED, D_DECISION,
    D_NODE, D_MOUNT, D_FS, D_CAPACITY, D_FREE, D_READONLY,
    D_SCAN, D_FILES, D_DIRS, D_DATA, D_SUSPICIOUS, D_MALWARE,
    D_COUNT
};

typedef struct {
    const char *bg;
    const char *fg;
} row_style_t;

static const row_style_t STYLE_ALLOWED  = { "#ecfdf5", "#065f46" };
static const row_style_t STYLE_BLOCKED  = { "#fef2f2", "#991b1b" };
static const row_style_t STYLE_DANGER   = { "#fee2e2", "#7f1d1d" };
static const row_style_t STYLE_EXISTING = { "#f8fafc", "#334155" };
static const row_style_t STYLE_PENDING  = { "#fffbeb", "#92400e" };
static const row_style_t STYLE_REMOVED  = { "#ffffff", "#9ca3af" };

/* Everything the dashboard knows about one device. */
typedef struct {
    int used;
    char v[D_COUNT][256];
} dev_rec_t;

typedef struct {
    GtkWidget *window;
    GtkWidget *status_pill;
    GtkWidget *val_total, *val_allowed, *val_blocked, *val_alerts;
    GtkListStore *devices;
    GtkListStore *activity;
    GtkWidget *device_view;
    GtkWidget *activity_view;
    GtkWidget *detail_title;
    GtkWidget *detail_hint;
    GtkWidget *detail_grid;
    GtkWidget *detail_val[D_COUNT];
    GtkWidget *banner_revealer, *banner_title, *banner_text;
    GtkWidget *footer;
    guint banner_timer;
    int total, allowed, blocked, alerts;
    dev_rec_t recs[MAX_DEVICES];
    char selected[64];
    char fifo_path[256];
    int fifo_fd;
    GString *buffer;
    int demo;
} App;

static const char *const DETAIL_LABEL[D_COUNT] = {
    "Device", "Manufacturer", "Port", "Vendor : Product ID", "Serial number", "Device class",
    "Interfaces", "USB speed", "Connected at", "Security decision",
    "Device node", "Mount point", "File system", "Capacity", "Free space", "Read-only protection",
    "Scan status", "Files", "Folders", "Total data", "Suspicious files", "Malware scan (ClamAV)"
};

static const char *CSS =
    "window.cs-main { background-color: #f1f5f9; }"
    ".cs-header { background-color: #0f172a; padding: 16px 24px; }"
    ".cs-title { color: #ffffff; font-size: 20px; font-weight: bold; }"
    ".cs-subtitle { color: #94a3b8; font-size: 11px; }"
    ".cs-pill { border-radius: 14px; padding: 5px 14px; font-weight: bold; font-size: 11px; }"
    ".cs-pill-ok { background-color: #064e3b; color: #a7f3d0; }"
    ".cs-pill-wait { background-color: #78350f; color: #fde68a; }"
    ".cs-pill-off { background-color: #334155; color: #e2e8f0; }"
    ".cs-pill-demo { background-color: #1e3a8a; color: #bfdbfe; }"
    ".cs-card { background-color: #ffffff; border: 1px solid #e2e8f0; border-radius: 10px;"
    "           padding: 12px 18px; }"
    ".cs-card-value { font-size: 28px; font-weight: bold; }"
    ".cs-card-label { font-size: 11px; color: #64748b; }"
    ".cs-total { color: #0f172a; } .cs-allowed { color: #047857; }"
    ".cs-blocked { color: #b91c1c; } .cs-alerts { color: #c2410c; }"
    ".cs-section { font-size: 13px; font-weight: bold; color: #0f172a; }"
    ".cs-panel { background-color: #ffffff; border: 1px solid #e2e8f0; border-radius: 10px;"
    "            padding: 6px; }"
    ".cs-details { background-color: #ffffff; border: 1px solid #e2e8f0; border-radius: 10px;"
    "              padding: 14px 16px; }"
    ".cs-detail-title { font-size: 15px; font-weight: bold; color: #0f172a; }"
    ".cs-detail-hint { font-size: 11px; color: #64748b; }"
    ".cs-group { font-size: 11px; font-weight: bold; color: #2563eb; }"
    ".cs-key { font-size: 11px; color: #64748b; }"
    ".cs-value { font-size: 12px; color: #0f172a; }"
    ".cs-banner { background-color: #b91c1c; border-radius: 10px; padding: 10px 16px; }"
    ".cs-banner-title { color: #ffffff; font-weight: bold; font-size: 13px; }"
    ".cs-banner-text { color: #fee2e2; font-size: 12px; }"
    ".cs-footer { color: #64748b; font-size: 11px; }"
    ".cs-demo-note { color: #1e3a8a; font-weight: bold; font-size: 11px; }"
    "treeview.view { background-color: #ffffff; color: #0f172a; }"
    "treeview.view:selected { background-color: #dbeafe; color: #0f172a; }"
    "treeview.view header button { background-color: #f8fafc; color: #334155;"
    "                              border-color: #e2e8f0; font-weight: bold; }"
    "scrolledwindow, viewport { background-color: #ffffff; }";

/* ============================================================== helpers */
static int is_set(const char *s)
{
    return s && s[0] && strcmp(s, "-") != 0;
}

static void now_hms(char *out, size_t n)
{
    time_t now = time(NULL);
    struct tm tmv;
    localtime_r(&now, &tmv);
    strftime(out, n, "%H:%M:%S", &tmv);
}

static void set_status(App *app, const char *css_class, const char *text)
{
    GtkStyleContext *sc = gtk_widget_get_style_context(app->status_pill);
    gtk_style_context_remove_class(sc, "cs-pill-ok");
    gtk_style_context_remove_class(sc, "cs-pill-wait");
    gtk_style_context_remove_class(sc, "cs-pill-off");
    gtk_style_context_remove_class(sc, "cs-pill-demo");
    gtk_style_context_add_class(sc, css_class);
    gtk_label_set_text(GTK_LABEL(app->status_pill), text);
}

static void set_number(GtkWidget *label, int value)
{
    char buf[16];
    snprintf(buf, sizeof buf, "%d", value);
    gtk_label_set_text(GTK_LABEL(label), buf);
}

static void update_counters(App *app)
{
    set_number(app->val_total, app->total);
    set_number(app->val_allowed, app->allowed);
    set_number(app->val_blocked, app->blocked);
    set_number(app->val_alerts, app->alerts);
}

/* Keeps the newest entry (inserted at the top) visible. The scroll is applied
 * from an idle callback, after GTK has laid out the inserted row. */
static gboolean scroll_to_top_idle(gpointer data)
{
    GtkWidget *view = data;
    GtkTreePath *first = gtk_tree_path_new_first();
    if (gtk_tree_model_iter_n_children(gtk_tree_view_get_model(GTK_TREE_VIEW(view)), NULL) > 0)
        gtk_tree_view_scroll_to_cell(GTK_TREE_VIEW(view), first, NULL, TRUE, 0.0f, 0.0f);
    gtk_tree_path_free(first);
    g_object_unref(view);
    return G_SOURCE_REMOVE;
}

static void scroll_to_top(GtkWidget *view)
{
    if (view)
        g_idle_add(scroll_to_top_idle, g_object_ref(view));
}

/* ======================================================= device records */
static dev_rec_t *rec_find(App *app, const char *port, int create)
{
    if (!is_set(port))
        return NULL;
    for (int i = 0; i < MAX_DEVICES; i++)
        if (app->recs[i].used && strcmp(app->recs[i].v[D_PORT], port) == 0)
            return &app->recs[i];
    if (!create)
        return NULL;
    for (int i = 0; i < MAX_DEVICES; i++) {
        if (!app->recs[i].used) {
            dev_rec_t *r = &app->recs[i];
            memset(r, 0, sizeof *r);
            r->used = 1;
            for (int k = 0; k < D_COUNT; k++)
                g_strlcpy(r->v[k], "-", sizeof r->v[k]);
            g_strlcpy(r->v[D_PORT], port, sizeof r->v[D_PORT]);
            return r;
        }
    }
    return NULL;
}

static void rec_set(dev_rec_t *r, int field, const char *value)
{
    if (r && value)
        g_strlcpy(r->v[field], value, sizeof r->v[field]); /* truncates long text safely */
}

/* Starts a fresh record for a newly connected device. */
static dev_rec_t *rec_reset(App *app, const cs_event_t *ev)
{
    dev_rec_t *r = rec_find(app, ev->sysname, 1);
    if (!r)
        return NULL;
    char port[64];
    snprintf(port, sizeof port, "%s", ev->sysname);
    for (int k = 0; k < D_COUNT; k++)
        g_strlcpy(r->v[k], "-", sizeof r->v[k]);
    rec_set(r, D_PORT, port);
    if (is_set(ev->name))
        rec_set(r, D_NAME, ev->name);
    if (is_set(ev->vidpid))
        rec_set(r, D_VIDPID, ev->vidpid);
    return r;
}

static void speed_label(const char *mbps, char *out, size_t n)
{
    if (!is_set(mbps)) {
        snprintf(out, n, "-");
        return;
    }
    double v = atof(mbps);
    const char *gen = v >= 20000 ? "USB 3.2" : v >= 10000 ? "USB 3.1" : v >= 5000 ? "USB 3.0"
                    : v >= 480 ? "USB 2.0" : v >= 12 ? "USB 1.1" : "USB 1.0";
    snprintf(out, n, "%.32s Mbps (%s)", mbps, gen);
}

/* ======================================================= details panel */
static void show_details(App *app, const char *port)
{
    dev_rec_t *r = rec_find(app, port, 0);
    if (!r) {
        gtk_label_set_text(GTK_LABEL(app->detail_title), "No device selected");
        gtk_label_set_text(GTK_LABEL(app->detail_hint),
                           "Connect a USB device, or select one in the list.");
        gtk_widget_hide(app->detail_grid);
        return;
    }
    snprintf(app->selected, sizeof app->selected, "%s", port);
    gtk_label_set_text(GTK_LABEL(app->detail_title), r->v[D_NAME]);
    char hint[160];
    snprintf(hint, sizeof hint, "Port %.60s  -  %.60s", r->v[D_PORT], r->v[D_VIDPID]);
    gtk_label_set_text(GTK_LABEL(app->detail_hint), hint);
    for (int k = 0; k < D_COUNT; k++)
        gtk_label_set_text(GTK_LABEL(app->detail_val[k]), r->v[k]);
    gtk_widget_show_all(app->detail_grid);
}

static void refresh_if_selected(App *app, const char *port)
{
    if (app->selected[0] && strcmp(app->selected, port) == 0)
        show_details(app, port);
}

static void on_selection_changed(GtkTreeSelection *sel, gpointer data)
{
    App *app = data;
    GtkTreeModel *m;
    GtkTreeIter it;
    if (gtk_tree_selection_get_selected(sel, &m, &it)) {
        gchar *port = NULL;
        gtk_tree_model_get(m, &it, DEV_PORT, &port, -1);
        if (port)
            show_details(app, port);
        g_free(port);
    }
}

/* =========================================================== device list */
static gboolean find_device(App *app, const char *port, GtkTreeIter *iter)
{
    GtkTreeModel *m = GTK_TREE_MODEL(app->devices);
    gboolean ok = gtk_tree_model_get_iter_first(m, iter);
    while (ok) {
        gchar *p = NULL;
        gtk_tree_model_get(m, iter, DEV_PORT, &p, -1);
        gboolean match = (p && strcmp(p, port) == 0);
        g_free(p);
        if (match)
            return TRUE;
        ok = gtk_tree_model_iter_next(m, iter);
    }
    return FALSE;
}

static void select_device(App *app, const char *port)
{
    GtkTreeIter it;
    if (find_device(app, port, &it))
        gtk_tree_selection_select_iter(gtk_tree_view_get_selection(GTK_TREE_VIEW(app->device_view)), &it);
    show_details(app, port);
}

/* Inserts or updates the list row of a device. */
static void upsert_row(App *app, const cs_event_t *ev, const char *status, row_style_t style)
{
    if (!is_set(ev->sysname))
        return;
    GtkTreeIter it;
    if (!find_device(app, ev->sysname, &it)) {
        gtk_list_store_prepend(app->devices, &it);
        gtk_list_store_set(app->devices, &it, DEV_PORT, ev->sysname, DEV_NAME, "-",
                           DEV_VIDPID, "-", -1);
        scroll_to_top(app->device_view);
    }
    if (is_set(ev->name))
        gtk_list_store_set(app->devices, &it, DEV_NAME, ev->name, -1);
    if (is_set(ev->vidpid))
        gtk_list_store_set(app->devices, &it, DEV_VIDPID, ev->vidpid, -1);
    gtk_list_store_set(app->devices, &it, DEV_STATUS, status, DEV_BG, style.bg,
                       DEV_FG, style.fg, -1);
}

static void set_row_status(App *app, const char *port, const char *status, const row_style_t *style)
{
    GtkTreeIter it;
    if (!find_device(app, port, &it))
        return;
    gtk_list_store_set(app->devices, &it, DEV_STATUS, status, -1);
    if (style)
        gtk_list_store_set(app->devices, &it, DEV_BG, style->bg, DEV_FG, style->fg, -1);
}

/* ========================================================== activity log */
static void add_activity(App *app, const char *event, const char *color, const char *fmt, ...)
    G_GNUC_PRINTF(4, 5);

static void add_activity(App *app, const char *event, const char *color, const char *fmt, ...)
{
    char text[1024], ts[16];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(text, sizeof text, fmt, ap);
    va_end(ap);
    now_hms(ts, sizeof ts);

    GtkTreeIter it;
    gtk_list_store_prepend(app->activity, &it);
    gtk_list_store_set(app->activity, &it, ACT_TIME, ts, ACT_EVENT, event,
                       ACT_DETAIL, text, ACT_FG, color, -1);

    int n = gtk_tree_model_iter_n_children(GTK_TREE_MODEL(app->activity), NULL);
    if (n > MAX_ACTIVITY &&
        gtk_tree_model_iter_nth_child(GTK_TREE_MODEL(app->activity), &it, NULL, n - 1))
        gtk_list_store_remove(app->activity, &it);
    scroll_to_top(app->activity_view);
}

static gboolean hide_banner(gpointer data)
{
    App *app = data;
    gtk_revealer_set_reveal_child(GTK_REVEALER(app->banner_revealer), FALSE);
    app->banner_timer = 0;
    return G_SOURCE_REMOVE;
}

static void show_banner(App *app, const char *title, const char *text)
{
    gtk_label_set_text(GTK_LABEL(app->banner_title), title);
    gtk_label_set_text(GTK_LABEL(app->banner_text), text);
    gtk_revealer_set_reveal_child(GTK_REVEALER(app->banner_revealer), TRUE);
    if (app->banner_timer)
        g_source_remove(app->banner_timer);
    app->banner_timer = g_timeout_add_seconds(BANNER_SECONDS, hide_banner, app);
}

/* ========================================================= event handling */
static void reset_session(App *app)
{
    gtk_list_store_clear(app->devices);
    gtk_list_store_clear(app->activity);
    memset(app->recs, 0, sizeof app->recs);
    app->selected[0] = '\0';
    app->total = app->allowed = app->blocked = app->alerts = 0;
    show_details(app, "");
}

static void handle_event(App *app, const cs_event_t *ev)
{
    const char *e = ev->event;
    char buf[1024], val[256], val2[256];
    dev_rec_t *r = NULL;

    if (strcmp(e, "START") == 0) {
        reset_session(app);
        if (app->demo)
            set_status(app, "cs-pill-demo", "Demo - simulated data");
        else
            set_status(app, "cs-pill-ok", "Monitor running");
        add_activity(app, "START", "#0f172a", "Monitor started (version %s)", ev->detail);

    } else if (strcmp(e, "STOP") == 0) {
        if (!app->demo)
            set_status(app, "cs-pill-off", "Monitor stopped");
        add_activity(app, "STOP", "#475569", "Monitor stopped");

    } else if (strcmp(e, "EXISTING") == 0) {
        r = rec_reset(app, ev);
        snprintf(buf, sizeof buf, "Connected before start-up (%s)", ev->detail);
        rec_set(r, D_CONNECTED, "Before the monitor started");
        rec_set(r, D_DECISION, strcmp(ev->detail, "Trusted") == 0
                                   ? "Trusted (whitelisted) - not re-evaluated"
                                   : "Untrusted - reconnect it to apply the policy");
        rec_set(r, D_SCAN, strcmp(ev->detail, "Trusted") == 0
                               ? "Pending"
                               : "Not scanned (untrusted device present at start-up)");
        upsert_row(app, ev, buf, STYLE_EXISTING);
        add_activity(app, "EXISTING", "#334155", "%s %s present at start-up (%s)",
                     ev->sysname, ev->name, ev->detail);
        if (!app->selected[0])
            select_device(app, ev->sysname);

    } else if (strcmp(e, "ADD") == 0) {
        app->total++;
        r = rec_reset(app, ev);
        now_hms(val, sizeof val);
        rec_set(r, D_CONNECTED, val);
        rec_set(r, D_CLASS, ev->detail);
        rec_set(r, D_DECISION, "Analyzing...");
        upsert_row(app, ev, "Analyzing...", STYLE_PENDING);
        add_activity(app, "ADD", "#1d4ed8", "%s %s connected (%s)", ev->sysname, ev->name,
                     ev->detail);
        select_device(app, ev->sysname);  /* the newest device is shown automatically */

    } else if (strcmp(e, "INFO") == 0) {
        r = rec_find(app, ev->sysname, 1);
        if (r) {
            if (is_set(ev->name))
                rec_set(r, D_NAME, ev->name);
            if (is_set(ev->vidpid))
                rec_set(r, D_VIDPID, ev->vidpid);
            if (cs_kv_get(ev->detail, "manufacturer", val, sizeof val) == 0)
                rec_set(r, D_MANUFACTURER, val);
            if (cs_kv_get(ev->detail, "serial", val, sizeof val) == 0)
                rec_set(r, D_SERIAL, is_set(val) ? val : "Not reported by the device");
            if (cs_kv_get(ev->detail, "class", val, sizeof val) == 0)
                rec_set(r, D_CLASS, val);
            if (cs_kv_get(ev->detail, "interfaces", val, sizeof val) == 0)
                rec_set(r, D_INTERFACES, val);
            if (cs_kv_get(ev->detail, "speed", val, sizeof val) == 0) {
                speed_label(val, val2, sizeof val2);
                rec_set(r, D_SPEED, val2);
            }
            if (strstr(r->v[D_CLASS], "storage") == NULL && strstr(r->v[D_CLASS], "Storage") == NULL)
                rec_set(r, D_SCAN, "Not applicable (not a storage device)");
        }

    } else if (strcmp(e, "ALLOW") == 0) {
        app->allowed++;
        r = rec_find(app, ev->sysname, 1);
        rec_set(r, D_DECISION, "Allowed - trusted device (whitelist match)");
        if (r && strstr(r->v[D_CLASS], "torage"))
            rec_set(r, D_SCAN, "Waiting for the drive to be mounted...");
        upsert_row(app, ev, "Allowed - trusted device", STYLE_ALLOWED);
        add_activity(app, "ALLOW", "#047857", "%s %s allowed - trusted device", ev->sysname,
                     ev->name);

    } else if (strcmp(e, "BLOCK") == 0) {
        app->blocked++;
        r = rec_find(app, ev->sysname, 1);
        GtkTreeIter it;
        gboolean danger = FALSE;
        if (find_device(app, ev->sysname, &it)) {
            gchar *bg = NULL;
            gtk_tree_model_get(GTK_TREE_MODEL(app->devices), &it, DEV_BG, &bg, -1);
            danger = (bg && strcmp(bg, STYLE_DANGER.bg) == 0);
            g_free(bg);
        }
        snprintf(buf, sizeof buf, "Blocked - %s", ev->detail);
        rec_set(r, D_DECISION, buf);
        rec_set(r, D_SCAN, "Not scanned (device blocked)");
        upsert_row(app, ev, buf, danger ? STYLE_DANGER : STYLE_BLOCKED);
        add_activity(app, "BLOCK", "#b91c1c", "%s %s blocked - %s", ev->sysname, ev->name,
                     ev->detail);
        snprintf(buf, sizeof buf, "%s (%s) - %s", ev->name, ev->vidpid, ev->detail);
        show_banner(app, "USB device blocked", buf);

    } else if (strcmp(e, "BADUSB") == 0) {
        app->alerts++;
        r = rec_find(app, ev->sysname, 1);
        snprintf(buf, sizeof buf, "BadUSB suspected - %s", ev->detail);
        rec_set(r, D_DECISION, buf);
        upsert_row(app, ev, buf, STYLE_DANGER);
        add_activity(app, "BADUSB", "#7f1d1d", "%s %s - %s", ev->sysname, ev->name, ev->detail);
        snprintf(buf, sizeof buf, "%s (%s) - %s", ev->name, ev->vidpid, ev->detail);
        show_banner(app, "BadUSB attack suspected", buf);

    } else if (strcmp(e, "MOUNT") == 0) {
        r = rec_find(app, ev->sysname, 1);
        if (r && cs_kv_get(ev->detail, "error", val, sizeof val) == 0) {
            rec_set(r, D_MOUNT, "Not mounted");
            rec_set(r, D_READONLY, "-");
            snprintf(buf, sizeof buf, "Skipped - %s", val);
            rec_set(r, D_SCAN, buf);
            add_activity(app, "MOUNT", "#92400e", "%s %s: %s", ev->sysname, ev->name, val);
        } else if (r) {
            unsigned long long size = 0, freeb = 0;
            if (cs_kv_get(ev->detail, "node", val, sizeof val) == 0) rec_set(r, D_NODE, val);
            if (cs_kv_get(ev->detail, "mount", val, sizeof val) == 0) rec_set(r, D_MOUNT, val);
            if (cs_kv_get(ev->detail, "fs", val, sizeof val) == 0) rec_set(r, D_FS, val);
            if (cs_kv_get(ev->detail, "size", val, sizeof val) == 0) size = strtoull(val, NULL, 10);
            if (cs_kv_get(ev->detail, "free", val, sizeof val) == 0) freeb = strtoull(val, NULL, 10);
            cs_format_bytes(size, val, sizeof val);
            rec_set(r, D_CAPACITY, val);
            cs_format_bytes(freeb, val, sizeof val);
            if (size > 0)
                snprintf(val2, sizeof val2, "%.64s (%.0f%% free)", val, 100.0 * (double)freeb / (double)size);
            else
                snprintf(val2, sizeof val2, "%s", val);
            rec_set(r, D_FREE, val2);
            add_activity(app, "MOUNT", "#0f766e", "%s %s mounted at %s (%s, %s)", ev->sysname,
                         ev->name, r->v[D_MOUNT], r->v[D_FS], r->v[D_CAPACITY]);
        }

    } else if (strcmp(e, "READONLY") == 0) {
        r = rec_find(app, ev->sysname, 1);
        rec_set(r, D_READONLY, strncmp(ev->detail, "/run/cybershield/", 17) == 0
                                   ? "Enabled (inspection mount: read-only, noexec)"
                                   : "Enabled (read-only, noexec, nosuid, nodev)");
        GtkTreeIter it;
        if (find_device(app, ev->sysname, &it)) {
            gchar *cur = NULL;
            gtk_tree_model_get(GTK_TREE_MODEL(app->devices), &it, DEV_STATUS, &cur, -1);
            if (cur && !strstr(cur, "read-only")) {
                snprintf(buf, sizeof buf, "%s, read-only", cur);
                gtk_list_store_set(app->devices, &it, DEV_STATUS, buf, -1);
            }
            g_free(cur);
        }
        add_activity(app, "READONLY", "#6d28d9", "%s read-only at %s", ev->sysname, ev->detail);

    } else if (strcmp(e, "READONLY_OFF") == 0) {
        r = rec_find(app, ev->sysname, 1);
        rec_set(r, D_READONLY, ev->detail);

    } else if (strcmp(e, "SCAN") == 0) {
        r = rec_find(app, ev->sysname, 1);
        if (r && strstr(ev->detail, "started"))
            rec_set(r, D_SCAN, "Scanning...");
        add_activity(app, "SCAN", "#0369a1", "%s %s: %s", ev->sysname, ev->name, ev->detail);

    } else if (strcmp(e, "SCAN_PROGRESS") == 0) {
        r = rec_find(app, ev->sysname, 1);
        if (r) {
            char files[32] = "0", dirs[32] = "0";
            cs_kv_get(ev->detail, "files", files, sizeof files);
            cs_kv_get(ev->detail, "dirs", dirs, sizeof dirs);
            snprintf(buf, sizeof buf, "Scanning... %.30s files checked", files);
            rec_set(r, D_SCAN, buf);
            rec_set(r, D_FILES, files);
            rec_set(r, D_DIRS, dirs);
        }

    } else if (strcmp(e, "SCAN_RESULT") == 0) {
        r = rec_find(app, ev->sysname, 1);
        if (r) {
            int susp = 0, mal = 0, limit = 0;
            if (cs_kv_get(ev->detail, "files", val, sizeof val) == 0) rec_set(r, D_FILES, val);
            if (cs_kv_get(ev->detail, "dirs", val, sizeof val) == 0) rec_set(r, D_DIRS, val);
            if (cs_kv_get(ev->detail, "bytes", val, sizeof val) == 0) {
                cs_format_bytes(strtoull(val, NULL, 10), val2, sizeof val2);
                rec_set(r, D_DATA, val2);
            }
            if (cs_kv_get(ev->detail, "suspicious", val, sizeof val) == 0) susp = atoi(val);
            if (cs_kv_get(ev->detail, "malware", val, sizeof val) == 0) mal = atoi(val);
            if (cs_kv_get(ev->detail, "limit", val, sizeof val) == 0) limit = atoi(val);
            snprintf(buf, sizeof buf, susp ? "%d found" : "None", susp);
            rec_set(r, D_SUSPICIOUS, buf);
            if (cs_kv_get(ev->detail, "clamav", val, sizeof val) == 0) {
                if (mal > 0)
                    snprintf(buf, sizeof buf, "%d infected file(s)", mal);
                else
                    snprintf(buf, sizeof buf, "%c%.200s", g_ascii_toupper(val[0]), val + 1);
                rec_set(r, D_MALWARE, buf);
            }
            rec_set(r, D_SCAN, limit ? "Completed (file limit reached)" : "Completed");
        }

    } else if (strcmp(e, "SUSPICIOUS") == 0) {
        app->alerts++;                    /* one incident per scanned device */
        add_activity(app, "SUSPICIOUS", "#c2410c", "%s %s: %s", ev->sysname, ev->name, ev->detail);
        snprintf(buf, sizeof buf, "%s (%s) - %s", ev->name, ev->vidpid, ev->detail);
        show_banner(app, "Suspicious files on a trusted device", buf);

    } else if (strcmp(e, "FILE_ALERT") == 0) {
        add_activity(app, "FILE", "#c2410c", "%s - %s", ev->name, ev->detail);

    } else if (strcmp(e, "REMOVE") == 0) {
        r = rec_find(app, ev->sysname, 0);
        if (r) {
            now_hms(val, sizeof val);
            snprintf(buf, sizeof buf, "Disconnected at %s", val);
            rec_set(r, D_DECISION, buf);
        }
        set_row_status(app, ev->sysname, "Disconnected", &STYLE_REMOVED);
        add_activity(app, "REMOVE", "#64748b", "%s %s disconnected", ev->sysname, ev->name);

    } else {
        add_activity(app, e, "#334155", "%s %s %s", ev->sysname, ev->name, ev->detail);
    }

    update_counters(app);
    if (is_set(ev->sysname))
        refresh_if_selected(app, ev->sysname);
}

static void handle_line(App *app, const char *line)
{
    cs_event_t ev;
    if (cs_event_parse(line, &ev) == 0)
        handle_event(app, &ev);
}

/* ============================================================ FIFO input */
static gboolean on_fifo_readable(gint fd, GIOCondition cond, gpointer data)
{
    App *app = data;
    (void)cond;
    char chunk[4096];
    for (;;) {
        ssize_t n = read(fd, chunk, sizeof chunk);
        if (n > 0) {
            g_string_append_len(app->buffer, chunk, n);
            continue;
        }
        if (n < 0 && errno == EINTR)
            continue;
        break; /* EAGAIN: no more data for now */
    }

    char *nl;
    while ((nl = memchr(app->buffer->str, '\n', app->buffer->len)) != NULL) {
        size_t len = (size_t)(nl - app->buffer->str);
        char *line = g_strndup(app->buffer->str, len);
        handle_line(app, line);
        g_free(line);
        g_string_erase(app->buffer, 0, (gssize)(len + 1));
    }
    return G_SOURCE_CONTINUE;
}

static gboolean open_fifo(gpointer data)
{
    App *app = data;
    struct stat st;
    if (stat(app->fifo_path, &st) != 0) {
        if (mkfifo(app->fifo_path, 0666) == 0)
            chmod(app->fifo_path, 0666);
    } else if (!S_ISFIFO(st.st_mode)) {
        set_status(app, "cs-pill-off", "Invalid event source");
        return G_SOURCE_CONTINUE; /* retry later */
    }

    /* O_RDWR keeps the pipe open even when no writer exists, so the read side
     * never sees end-of-file and the monitor can connect at any time. */
    app->fifo_fd = open(app->fifo_path, O_RDWR | O_NONBLOCK | O_CLOEXEC);
    if (app->fifo_fd < 0) {
        set_status(app, "cs-pill-off", "Event source unavailable");
        return G_SOURCE_CONTINUE;
    }
    g_unix_fd_add(app->fifo_fd, G_IO_IN, on_fifo_readable, app);
    set_status(app, "cs-pill-wait", "Waiting for monitor");
    return G_SOURCE_REMOVE;
}

/* ================================================================= demo */
static const struct {
    guint delay_ms;
    const char *line;
} DEMO[] = {
    {  300, "START|-|-|CyberShield|2.6" },
    {  600, "EXISTING|1-3|046d:c077|USB Optical Mouse|Trusted" },
    {  650, "INFO|1-3|046d:c077|USB Optical Mouse|manufacturer=Logitech;serial=-;class=HID (keyboard/mouse);speed=12;interfaces=1;authorized=yes" },
    { 1600, "ADD|1-1|0781:5581|SanDisk Ultra|Mass storage" },
    { 1650, "INFO|1-1|0781:5581|SanDisk Ultra|manufacturer=SanDisk;serial=4C530001250918115454;class=Mass storage;speed=480;interfaces=1;authorized=yes" },
    { 1900, "ALLOW|1-1|0781:5581|SanDisk Ultra|Trusted device (whitelist match)" },
    { 3000, "MOUNT|1-1|0781:5581|SanDisk Ultra|node=/dev/sdb1;fs=vfat;size=15938355200;free=11811160064;mount=/media/user/SANDISK" },
    { 3300, "READONLY|1-1|0781:5581|SanDisk Ultra|/media/user/SANDISK" },
    { 3500, "SCAN|1-1|0781:5581|SanDisk Ultra|Scan started" },
    { 3800, "SCAN_PROGRESS|1-1|0781:5581|SanDisk Ultra|files=100;dirs=9" },
    { 4100, "SCAN_PROGRESS|1-1|0781:5581|SanDisk Ultra|files=300;dirs=24" },
    { 4300, "FILE_ALERT|1-1|0781:5581|/media/user/SANDISK/autorun.inf|Autorun file" },
    { 4600, "SCAN|1-1|0781:5581|SanDisk Ultra|Scan completed: 342 files, 1 suspicious" },
    { 4650, "SCAN_RESULT|1-1|0781:5581|SanDisk Ultra|files=342;dirs=27;bytes=4127195136;suspicious=1;malware=0;clamav=not requested;limit=0" },
    { 4700, "SUSPICIOUS|1-1|0781:5581|SanDisk Ultra|1 suspicious file(s) found" },
    { 7000, "ADD|1-2|abcd:1234|Flash Disk|Storage + HID" },
    { 7050, "INFO|1-2|abcd:1234|Flash Disk|manufacturer=Generic;serial=-;class=Storage + HID;speed=12;interfaces=2;authorized=yes" },
    { 7300, "BADUSB|1-2|abcd:1234|Flash Disk|Device exposes both mass-storage and keyboard (HID) interfaces" },
    { 7600, "BLOCK|1-2|abcd:1234|Flash Disk|suspected BadUSB, not in whitelist" },
    { 10000, "ADD|1-4|0951:1666|DataTraveler 3.0|Mass storage" },
    { 10050, "INFO|1-4|0951:1666|DataTraveler 3.0|manufacturer=Kingston;serial=60A44C413A8CF03169DA0B9A;class=Mass storage;speed=5000;interfaces=1;authorized=yes" },
    { 10300, "BLOCK|1-4|0951:1666|DataTraveler 3.0|not in whitelist" },
    { 12500, "REMOVE|1-2|abcd:1234|Flash Disk|Disconnected" },
};

typedef struct {
    App *app;
    const char *line;
} demo_step_t;

static gboolean demo_fire(gpointer data)
{
    demo_step_t *s = data;
    handle_line(s->app, s->line);
    g_free(s);
    return G_SOURCE_REMOVE;
}

static void run_demo(App *app)
{
    for (size_t i = 0; i < G_N_ELEMENTS(DEMO); i++) {
        demo_step_t *s = g_new(demo_step_t, 1);
        s->app = app;
        s->line = DEMO[i].line;
        g_timeout_add(DEMO[i].delay_ms, demo_fire, s);
    }
}

static void on_demo_clicked(GtkButton *b, gpointer data)
{
    (void)b;
    run_demo(data);
}

static void on_clear_clicked(GtkButton *b, gpointer data)
{
    App *app = data;
    (void)b;
    gtk_list_store_clear(app->activity);
    GtkTreeModel *m = GTK_TREE_MODEL(app->devices);
    GtkTreeIter it;
    gboolean ok = gtk_tree_model_get_iter_first(m, &it);
    while (ok) {
        gchar *st = NULL, *port = NULL;
        gtk_tree_model_get(m, &it, DEV_STATUS, &st, DEV_PORT, &port, -1);
        gboolean removed = (st && strcmp(st, "Disconnected") == 0);
        if (removed && port) {
            dev_rec_t *r = rec_find(app, port, 0);
            if (r)
                r->used = 0;
            if (strcmp(app->selected, port) == 0) {
                app->selected[0] = '\0';
                show_details(app, "");
            }
        }
        g_free(st);
        g_free(port);
        ok = removed ? gtk_list_store_remove(app->devices, &it) : gtk_tree_model_iter_next(m, &it);
    }
}

static void on_dismiss_clicked(GtkButton *b, gpointer data)
{
    (void)b;
    hide_banner(data);
}

/* =============================================================== layout */
static void add_class(GtkWidget *w, const char *cls)
{
    gtk_style_context_add_class(gtk_widget_get_style_context(w), cls);
}

static GtkWidget *make_label(const char *text, const char *cls, float xalign)
{
    GtkWidget *l = gtk_label_new(text);
    gtk_label_set_xalign(GTK_LABEL(l), xalign);
    if (cls)
        add_class(l, cls);
    return l;
}

static GtkWidget *make_card(const char *label, const char *value_class, GtkWidget **value_out)
{
    GtkWidget *card = gtk_box_new(GTK_ORIENTATION_VERTICAL, 2);
    add_class(card, "cs-card");
    GtkWidget *value = make_label("0", "cs-card-value", 0.0f);
    add_class(value, value_class);
    gtk_box_pack_start(GTK_BOX(card), value, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(card), make_label(label, "cs-card-label", 0.0f), FALSE, FALSE, 0);
    *value_out = value;
    return card;
}

static void add_column(GtkWidget *view, const char *title, int text_col, int bg_col,
                       int fg_col, int min_width, gboolean expand)
{
    GtkCellRenderer *r = gtk_cell_renderer_text_new();
    g_object_set(r, "ypad", 5, "xpad", 6, NULL);
    if (expand)
        g_object_set(r, "ellipsize", PANGO_ELLIPSIZE_END, NULL);
    GtkTreeViewColumn *c = gtk_tree_view_column_new_with_attributes(title, r, "text", text_col, NULL);
    if (bg_col >= 0)
        gtk_tree_view_column_add_attribute(c, r, "cell-background", bg_col);
    if (fg_col >= 0)
        gtk_tree_view_column_add_attribute(c, r, "foreground", fg_col);
    gtk_tree_view_column_set_min_width(c, min_width);
    gtk_tree_view_column_set_resizable(c, TRUE);
    gtk_tree_view_column_set_expand(c, expand);
    gtk_tree_view_append_column(GTK_TREE_VIEW(view), c);
}

static GtkWidget *make_panel(const char *title, GtkWidget *view, int min_height)
{
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    GtkWidget *panel = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    add_class(panel, "cs-panel");
    GtkWidget *sw = gtk_scrolled_window_new(NULL, NULL);
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(sw), GTK_POLICY_AUTOMATIC, GTK_POLICY_AUTOMATIC);
    gtk_widget_set_size_request(sw, -1, min_height);
    gtk_container_add(GTK_CONTAINER(sw), view);
    gtk_box_pack_start(GTK_BOX(panel), sw, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(box), make_label(title, "cs-section", 0.0f), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(box), panel, TRUE, TRUE, 0);
    return box;
}

/* Adds one group of key/value rows to the details grid at column 'col'. */
static int add_detail_group(App *app, const char *title, int first, int last, int col, int row)
{
    GtkWidget *gl = make_label(title, "cs-group", 0.0f);
    if (row > 0)
        gtk_widget_set_margin_top(gl, 10);
    gtk_grid_attach(GTK_GRID(app->detail_grid), gl, col, row++, 2, 1);
    for (int k = first; k <= last; k++) {
        GtkWidget *key = make_label(DETAIL_LABEL[k], "cs-key", 0.0f);
        gtk_widget_set_valign(key, GTK_ALIGN_START);
        gtk_grid_attach(GTK_GRID(app->detail_grid), key, col, row, 1, 1);
        app->detail_val[k] = make_label("-", "cs-value", 0.0f);
        gtk_label_set_selectable(GTK_LABEL(app->detail_val[k]), TRUE);
        gtk_label_set_line_wrap(GTK_LABEL(app->detail_val[k]), TRUE);
        gtk_label_set_line_wrap_mode(GTK_LABEL(app->detail_val[k]), PANGO_WRAP_WORD_CHAR);
        gtk_label_set_max_width_chars(GTK_LABEL(app->detail_val[k]), 26);
        gtk_widget_set_hexpand(app->detail_val[k], TRUE);
        gtk_grid_attach(GTK_GRID(app->detail_grid), app->detail_val[k], col + 1, row++, 1, 1);
    }
    return row;
}

static GtkWidget *make_details(App *app)
{
    GtkWidget *outer = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    gtk_box_pack_start(GTK_BOX(outer), make_label("Device Details", "cs-section", 0.0f), FALSE, FALSE, 0);

    GtkWidget *card = gtk_box_new(GTK_ORIENTATION_VERTICAL, 4);
    add_class(card, "cs-details");
    app->detail_title = make_label("No device selected", "cs-detail-title", 0.0f);
    gtk_label_set_ellipsize(GTK_LABEL(app->detail_title), PANGO_ELLIPSIZE_END);
    app->detail_hint = make_label("Connect a USB device, or select one in the list.", "cs-detail-hint", 0.0f);
    gtk_box_pack_start(GTK_BOX(card), app->detail_title, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(card), app->detail_hint, FALSE, FALSE, 0);

    /* Two columns: identification on the left, storage and scan on the right. */
    app->detail_grid = gtk_grid_new();
    gtk_grid_set_column_spacing(GTK_GRID(app->detail_grid), 12);
    gtk_grid_set_row_spacing(GTK_GRID(app->detail_grid), 3);
    gtk_widget_set_margin_top(app->detail_grid, 8);
    add_detail_group(app, "IDENTIFICATION", D_MANUFACTURER, D_DECISION, 0, 0);
    int row = add_detail_group(app, "STORAGE AND PROTECTION", D_NODE, D_READONLY, 2, 0);
    add_detail_group(app, "FILE SCAN", D_SCAN, D_MALWARE, 2, row);
    GtkWidget *spacer = gtk_label_new(""); /* gap between the two columns */
    gtk_widget_set_size_request(spacer, 10, -1);
    gtk_grid_insert_column(GTK_GRID(app->detail_grid), 2);
    gtk_grid_attach(GTK_GRID(app->detail_grid), spacer, 2, 0, 1, 1);
    app->detail_val[D_NAME] = gtk_label_new(""); /* the name is shown as the panel title */
    g_object_ref_sink(app->detail_val[D_NAME]);

    gtk_box_pack_start(GTK_BOX(card), app->detail_grid, FALSE, FALSE, 0);
    GtkWidget *sw = gtk_scrolled_window_new(NULL, NULL);
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(sw), GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
    gtk_container_add(GTK_CONTAINER(sw), card);
    gtk_box_pack_start(GTK_BOX(outer), sw, TRUE, TRUE, 0);
    return outer;
}

static void build_ui(App *app)
{
    GtkCssProvider *css = gtk_css_provider_new();
    gtk_css_provider_load_from_data(css, CSS, -1, NULL);
    gtk_style_context_add_provider_for_screen(gdk_screen_get_default(), GTK_STYLE_PROVIDER(css),
                                              GTK_STYLE_PROVIDER_PRIORITY_APPLICATION);
    g_object_unref(css);

    app->window = gtk_window_new(GTK_WINDOW_TOPLEVEL);
    gtk_window_set_title(GTK_WINDOW(app->window), app->demo
                         ? "CyberShield - Demo (simulated data)"
                         : "CyberShield - USB Device Security Monitor");
    gtk_window_set_default_size(GTK_WINDOW(app->window), 1300, 860);
    add_class(app->window, "cs-main");
    g_signal_connect(app->window, "destroy", G_CALLBACK(gtk_main_quit), NULL);

    GtkWidget *root = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    gtk_container_add(GTK_CONTAINER(app->window), root);

    /* Header */
    GtkWidget *header = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 12);
    add_class(header, "cs-header");
    GtkWidget *titles = gtk_box_new(GTK_ORIENTATION_VERTICAL, 2);
    gtk_box_pack_start(GTK_BOX(titles), make_label("CyberShield", "cs-title", 0.0f), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(titles), make_label("USB Device Security Monitor", "cs-subtitle", 0.0f),
                       FALSE, FALSE, 0);
    app->status_pill = gtk_label_new("");
    gtk_widget_set_valign(app->status_pill, GTK_ALIGN_CENTER);
    add_class(app->status_pill, "cs-pill");
    gtk_box_pack_start(GTK_BOX(header), titles, FALSE, FALSE, 0);
    gtk_box_pack_end(GTK_BOX(header), app->status_pill, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(root), header, FALSE, FALSE, 0);

    GtkWidget *body = gtk_box_new(GTK_ORIENTATION_VERTICAL, 14);
    gtk_container_set_border_width(GTK_CONTAINER(body), 18);
    gtk_box_pack_start(GTK_BOX(root), body, TRUE, TRUE, 0);

    /* Alert banner */
    app->banner_revealer = gtk_revealer_new();
    gtk_revealer_set_transition_type(GTK_REVEALER(app->banner_revealer),
                                     GTK_REVEALER_TRANSITION_TYPE_SLIDE_DOWN);
    GtkWidget *banner = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 12);
    add_class(banner, "cs-banner");
    GtkWidget *btexts = gtk_box_new(GTK_ORIENTATION_VERTICAL, 2);
    app->banner_title = make_label("", "cs-banner-title", 0.0f);
    app->banner_text = make_label("", "cs-banner-text", 0.0f);
    gtk_label_set_ellipsize(GTK_LABEL(app->banner_text), PANGO_ELLIPSIZE_END);
    gtk_box_pack_start(GTK_BOX(btexts), app->banner_title, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(btexts), app->banner_text, FALSE, FALSE, 0);
    GtkWidget *dismiss = gtk_button_new_with_label("Dismiss");
    gtk_widget_set_valign(dismiss, GTK_ALIGN_CENTER);
    g_signal_connect(dismiss, "clicked", G_CALLBACK(on_dismiss_clicked), app);
    gtk_box_pack_start(GTK_BOX(banner), btexts, TRUE, TRUE, 0);
    gtk_box_pack_end(GTK_BOX(banner), dismiss, FALSE, FALSE, 0);
    gtk_container_add(GTK_CONTAINER(app->banner_revealer), banner);
    gtk_box_pack_start(GTK_BOX(body), app->banner_revealer, FALSE, FALSE, 0);

    /* Statistic cards */
    GtkWidget *cards = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 14);
    gtk_box_set_homogeneous(GTK_BOX(cards), TRUE);
    gtk_box_pack_start(GTK_BOX(cards), make_card("DEVICES CONNECTED", "cs-total", &app->val_total), TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(cards), make_card("ALLOWED", "cs-allowed", &app->val_allowed), TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(cards), make_card("BLOCKED", "cs-blocked", &app->val_blocked), TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(cards), make_card("SECURITY ALERTS", "cs-alerts", &app->val_alerts), TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(body), cards, FALSE, FALSE, 0);

    /* Middle: device list (left) + device details (right), resizable divider */
    GtkWidget *middle = gtk_paned_new(GTK_ORIENTATION_HORIZONTAL);
    app->devices = gtk_list_store_new(DEV_COLS, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING,
                                      G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING);
    app->device_view = gtk_tree_view_new_with_model(GTK_TREE_MODEL(app->devices));
    g_object_unref(app->devices);
    add_column(app->device_view, "Port", DEV_PORT, DEV_BG, DEV_FG, 60, FALSE);
    add_column(app->device_view, "Device", DEV_NAME, DEV_BG, DEV_FG, 140, FALSE);
    add_column(app->device_view, "VID:PID", DEV_VIDPID, DEV_BG, DEV_FG, 90, FALSE);
    add_column(app->device_view, "Status", DEV_STATUS, DEV_BG, DEV_FG, 180, TRUE);
    g_signal_connect(gtk_tree_view_get_selection(GTK_TREE_VIEW(app->device_view)), "changed",
                     G_CALLBACK(on_selection_changed), app);
    GtkWidget *list_panel = make_panel("USB Devices", app->device_view, 330);
    gtk_widget_set_margin_end(list_panel, 8);
    GtkWidget *details = make_details(app);
    gtk_widget_set_margin_start(details, 8);
    gtk_paned_pack1(GTK_PANED(middle), list_panel, TRUE, FALSE);
    gtk_paned_pack2(GTK_PANED(middle), details, TRUE, FALSE);
    gtk_paned_set_position(GTK_PANED(middle), 560);
    gtk_box_pack_start(GTK_BOX(body), middle, TRUE, TRUE, 0);

    /* Activity log */
    app->activity = gtk_list_store_new(ACT_COLS, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING,
                                       G_TYPE_STRING);
    app->activity_view = gtk_tree_view_new_with_model(GTK_TREE_MODEL(app->activity));
    g_object_unref(app->activity);
    add_column(app->activity_view, "Time", ACT_TIME, -1, ACT_FG, 80, FALSE);
    add_column(app->activity_view, "Event", ACT_EVENT, -1, ACT_FG, 100, FALSE);
    add_column(app->activity_view, "Details", ACT_DETAIL, -1, ACT_FG, 500, TRUE);
    gtk_box_pack_start(GTK_BOX(body), make_panel("Activity Log", app->activity_view, 130), FALSE, TRUE, 0);

    /* Footer */
    GtkWidget *footer = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    GtkWidget *clear = gtk_button_new_with_label("Clear activity");
    g_signal_connect(clear, "clicked", G_CALLBACK(on_clear_clicked), app);
    char src[320];
    if (app->demo)
        snprintf(src, sizeof src, "DEMO MODE - simulated devices, not connected to the monitor");
    else
        snprintf(src, sizeof src, "Event source: %s", app->fifo_path);
    app->footer = make_label(src, app->demo ? "cs-demo-note" : "cs-footer", 1.0f);
    if (app->demo) {               /* simulated events are never offered in live mode */
        GtkWidget *demo = gtk_button_new_with_label("Replay demo");
        g_signal_connect(demo, "clicked", G_CALLBACK(on_demo_clicked), app);
        gtk_box_pack_start(GTK_BOX(footer), demo, FALSE, FALSE, 0);
    }
    gtk_box_pack_start(GTK_BOX(footer), clear, FALSE, FALSE, 0);
    gtk_box_pack_end(GTK_BOX(footer), app->footer, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(body), footer, FALSE, FALSE, 0);
}

/* Only one live dashboard may read the FIFO: two readers would split the events. */
static int acquire_instance_lock(void)
{
    char path[128];
    snprintf(path, sizeof path, "/tmp/cybershield-gui-%d.lock", (int)getuid());
    int fd = open(path, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (fd < 0)
        return 0;                        /* lock unavailable: do not prevent start-up */
    if (flock(fd, LOCK_EX | LOCK_NB) < 0) {
        close(fd);
        return -1;                       /* another dashboard is running */
    }
    return 0;                            /* descriptor stays open until exit */
}

static void usage(const char *prog)
{
    printf("Usage: %s [--demo] [--fifo PATH]\n"
           "  --demo        show simulated events (no monitor required)\n"
           "  --fifo PATH   event source (default: %s)\n", prog, CS_FIFO_DEFAULT);
}

int main(int argc, char *argv[])
{
    static App app;   /* static: large device table, lives for the whole program */
    memset(&app, 0, sizeof app);
    app.fifo_fd = -1;
    snprintf(app.fifo_path, sizeof app.fifo_path, "%s", CS_FIFO_DEFAULT);

    if (!gtk_init_check(&argc, &argv)) {
        fprintf(stderr, "No graphical display available. Start the dashboard from the desktop session.\n");
        return 1;
    }
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--demo") == 0) {
            app.demo = 1;
        } else if (strcmp(argv[i], "--fifo") == 0 && i + 1 < argc) {
            snprintf(app.fifo_path, sizeof app.fifo_path, "%s", argv[++i]);
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            usage(argv[0]);
            return 0;
        } else {
            usage(argv[0]);
            return 1;
        }
    }

    if (!app.demo && acquire_instance_lock() < 0) {
        fprintf(stderr, "The CyberShield dashboard is already open.\n");
        return 1;
    }

    g_object_set(gtk_settings_get_default(), "gtk-application-prefer-dark-theme", FALSE, NULL);
    app.buffer = g_string_new(NULL);
    build_ui(&app);

    gtk_widget_show_all(app.window);
    show_details(&app, "");

    if (app.demo) {
        set_status(&app, "cs-pill-demo", "Demo - simulated data");
        run_demo(&app);
    } else if (open_fifo(&app) == G_SOURCE_CONTINUE) {
        g_timeout_add_seconds(2, open_fifo, &app); /* retry until available */
    }

    gtk_main();

    if (app.fifo_fd >= 0)
        close(app.fifo_fd);
    g_string_free(app.buffer, TRUE);
    return 0;
}
