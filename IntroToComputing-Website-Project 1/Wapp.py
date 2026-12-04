from flask import Flask, render_template, request, redirect, url_for, session, jsonify
import predictor

app = Flask(__name__)
app.secret_key = "change-this-to-a-random-secret-key"


@app.route("/")
@app.route("/home")
def home():
    return render_template("home.html")


@app.route("/conditions", methods=["GET", "POST"])
def conditions():
    if request.method == "POST":
        if request.form.get("agree") == "yes":
            session["agreed_to_terms"] = True
            return redirect(url_for("index"))
    return render_template("conditions.html")


@app.route("/index")
def index():
    if not session.get("agreed_to_terms"):
        return redirect(url_for("conditions"))
    return render_template("index.html")


@app.route("/about")
def about():
    if not session.get("agreed_to_terms"):
        return redirect(url_for("conditions"))
    return render_template("about.html")


@app.route("/predict", methods=["POST"])
def predict():
    data = request.get_json(silent=True) or request.form
    target_url = data.get("url", "").strip()

    if not target_url:
        return jsonify({"error": "Please enter a URL to scan."}), 400

    try:
        result = predictor.predict_url(target_url)
        return jsonify(result)
    except Exception as e:
        return jsonify({"error": f"Scan failed: {str(e)}"}), 500


@app.route("/predict-batch", methods=["POST"])
def predict_batch():
    data = request.get_json(silent=True) or {}
    raw_urls = data.get("urls", [])

    if not isinstance(raw_urls, list) or not raw_urls:
        return jsonify({"error": "Provide a non-empty list of URLs to scan."}), 400

    # Clean, deduplicate while preserving order, and cap at 50 URLs per batch
    cleaned_urls = []
    seen = set()
    for item in raw_urls:
        u = str(item).strip()
        if u and u not in seen:
            seen.add(u)
            cleaned_urls.append(u)
        if len(cleaned_urls) >= 50:
            break

    if not cleaned_urls:
        return jsonify({"error": "No valid URLs found in the batch."}), 400

    try:
        results = [predictor.predict_url(u) for u in cleaned_urls]
        return jsonify({"count": len(results), "results": results})
    except Exception as e:
        return jsonify({"error": f"Batch scan failed: {str(e)}"}), 500


if __name__ == "__main__":
    app.run(debug=False)