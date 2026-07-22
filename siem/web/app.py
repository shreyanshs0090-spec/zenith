"""Flask dashboard for Zenith - a home SOC lab SIEM."""
from flask import Flask, render_template, request, jsonify, redirect, url_for

from siem.search import spl
from siem.search import lookups as lookups_mod

DEFAULT_PANELS = [
    ("Events over time", "* | timechart span=15m count by source", "line"),
    ("Top event sources", "* | top source limit=8", "bar"),
    ("Events by severity", "* | stats count by severity", "pie"),
    ("Top hosts", "* | top host limit=8", "bar"),
]


def _chart_spec(result, chart_type):
    if not result:
        return None
    if result.get("chart"):
        return result["chart"]
    if chart_type == "table":
        return None
    columns = result.get("columns") or []
    if len(columns) < 2:
        return None
    label_col, value_cols = columns[0], columns[1:]
    rows = result["rows"]
    if chart_type == "pie":
        return {
            "kind": "pie",
            "labels": [str(r.get(label_col)) for r in rows],
            "values": [r.get(value_cols[0]) or 0 for r in rows],
        }
    return {
        "kind": "line" if chart_type == "line" else "bar",
        "x": [str(r.get(label_col)) for r in rows],
        "series": {vc: [r.get(vc) or 0 for r in rows] for vc in value_cols},
    }


def create_app(db, app_dir, template_folder=None, static_folder=None):
    kwargs = {}
    if template_folder:
        kwargs["template_folder"] = template_folder
    if static_folder:
        kwargs["static_folder"] = static_folder
    app = Flask(__name__, **kwargs)

    def _run(query):
        try:
            return spl.run_query(db, query, app_dir=app_dir), None
        except spl.SearchError as e:
            return None, str(e)
        except Exception as e:
            return None, f"unexpected error: {e}"

    @app.route("/")
    def dashboard():
        stats = db.stats()
        alerts = db.recent_alerts(limit=10)
        events = db.recent_events(limit=15)
        return render_template("dashboard.html", stats=stats, alerts=alerts, events=events)

    # -- Search (SPL-style) -------------------------------------------------
    @app.route("/search")
    def search():
        q = request.args.get("q", "*")
        result, error = _run(q)
        saved = db.list_saved_searches()
        return render_template("search.html", q=q, result=result, error=error, saved=saved)

    @app.route("/api/search")
    def api_search():
        q = request.args.get("q", "*")
        result, error = _run(q)
        if error:
            return jsonify({"error": error}), 400
        return jsonify(result)

    @app.route("/search/save", methods=["POST"])
    def save_search():
        name = request.form.get("name", "").strip()
        query = request.form.get("query", "").strip()
        if name and query:
            db.create_saved_search(name, query)
        return redirect(url_for("reports"))

    @app.route("/search/save_alert", methods=["POST"])
    def save_alert():
        name = request.form.get("name", "").strip()
        query = request.form.get("query", "").strip()
        interval_seconds = int(request.form.get("interval_seconds", 300) or 300)
        trigger_count = int(request.form.get("trigger_count", 1) or 1)
        severity = request.form.get("severity", "warning")
        description = request.form.get("description", "")
        if name and query:
            db.create_alert_def(name, query, interval_seconds, trigger_count, severity, description)
        return redirect(url_for("alert_rules"))

    # -- Reports (saved searches) --------------------------------------------
    @app.route("/reports")
    def reports():
        return render_template("reports.html", saved=db.list_saved_searches())

    @app.route("/reports/<int:search_id>/delete", methods=["POST"])
    def delete_report(search_id):
        db.delete_saved_search(search_id)
        return redirect(url_for("reports"))

    # -- Alert rules (scheduled saved-search alerts) -------------------------
    @app.route("/alert-rules")
    def alert_rules():
        return render_template("alert_rules.html", defs=db.list_alert_defs())

    @app.route("/alert-rules", methods=["POST"])
    def create_alert_rule():
        name = request.form.get("name", "").strip()
        query = request.form.get("query", "").strip()
        interval_seconds = int(request.form.get("interval_seconds", 300) or 300)
        trigger_count = int(request.form.get("trigger_count", 1) or 1)
        severity = request.form.get("severity", "warning")
        description = request.form.get("description", "")
        if name and query:
            db.create_alert_def(name, query, interval_seconds, trigger_count, severity, description)
        return redirect(url_for("alert_rules"))

    @app.route("/alert-rules/<int:def_id>/toggle", methods=["POST"])
    def toggle_alert_rule(def_id):
        defn = db.get_alert_def(def_id)
        if defn:
            db.set_alert_def_enabled(def_id, not defn["enabled"])
        return redirect(url_for("alert_rules"))

    @app.route("/alert-rules/<int:def_id>/run", methods=["POST"])
    def run_alert_rule(def_id):
        from siem.rules import scheduled as scheduled_alerts
        defn = db.get_alert_def(def_id)
        if defn:
            scheduled_alerts._evaluate(db, app_dir, defn)
        return redirect(url_for("alert_rules"))

    @app.route("/alert-rules/<int:def_id>/delete", methods=["POST"])
    def delete_alert_rule(def_id):
        db.delete_alert_def(def_id)
        return redirect(url_for("alert_rules"))

    # -- Alerts (fired alert instances) --------------------------------------
    @app.route("/alerts")
    def alerts():
        status = request.args.get("status", "open")
        ack = None
        if status == "open":
            ack = False
        elif status == "acknowledged":
            ack = True
        rows = db.recent_alerts(limit=300, acknowledged=ack)
        return render_template("alerts.html", alerts=rows, status=status)

    @app.route("/alerts/<int:alert_id>/ack", methods=["POST"])
    def ack_alert(alert_id):
        db.acknowledge_alert(alert_id)
        return redirect(url_for("alerts", status=request.args.get("status", "open")))

    # -- Dashboards (custom chart panels) ------------------------------------
    @app.route("/dashboards")
    def dashboards_page():
        panels = db.list_dashboard_panels()
        if not panels:
            for i, (title, query, chart_type) in enumerate(DEFAULT_PANELS):
                db.create_dashboard_panel(title, query, chart_type, position=i)
            panels = db.list_dashboard_panels()

        panel_results = []
        for p in panels:
            result, error = _run(p["query"])
            panel_results.append({
                "panel": p,
                "result": result,
                "error": error,
                "chart_spec": _chart_spec(result, p["chart_type"]),
            })
        return render_template("dashboards.html", panels=panel_results)

    @app.route("/dashboards", methods=["POST"])
    def create_dashboard_panel():
        title = request.form.get("title", "").strip()
        query = request.form.get("query", "").strip()
        chart_type = request.form.get("chart_type", "bar")
        if title and query:
            db.create_dashboard_panel(title, query, chart_type)
        return redirect(url_for("dashboards_page"))

    @app.route("/dashboards/<int:panel_id>/delete", methods=["POST"])
    def delete_dashboard_panel(panel_id):
        db.delete_dashboard_panel(panel_id)
        return redirect(url_for("dashboards_page"))

    @app.route("/api/stats")
    def api_stats():
        return jsonify(db.stats())

    @app.route("/api/lookups")
    def api_lookups():
        return jsonify(lookups_mod.available_tables(app_dir))

    return app
