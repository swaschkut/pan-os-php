import json
import re
import os
import sys
from lxml import html

def extract_filename(action_string):
    """Extracts 'FILENAME.html' from 'actions=exportToExcel:FILENAME.html'"""
    match = re.search(r'exportToExcel:([^, ]+\.html)', action_string)
    return match.group(1) if match else None

def count_instances_in_file(folder_path, filename):
    """Parses the generated HTML file in the project folder to count data rows."""
    file_path = os.path.join(folder_path, filename)
    if not os.path.exists(file_path):
        return 0

    try:
        with open(file_path, 'rb') as f:
            page = html.document_fromstring(f.read(), parser=html.HTMLParser(encoding='utf-8', huge_tree=True))
            return max(0, sum(1 for row in page.iter('tr')) - 1)
    except Exception:
        return 0

def main():
    if len(sys.argv) < 4:
        print('Usage: python generate_report.py "projectfolderpath" "filename" visibility_assessment.json')
        sys.exit(1)

    project_folder = sys.argv[1]
    output_filename = sys.argv[2]
    json_config_path = sys.argv[3]

    if not output_filename.endswith('.html'):
        output_filename += '.html'

    if not os.path.exists(json_config_path):
        print(f"Error: JSON file '{json_config_path}' not found.")
        sys.exit(1)

    with open(json_config_path, 'r') as f:
        data = json.load(f)

    # UPDATED TEMPLATE: Added onload trigger to <body> and 'checked' attribute to <input>
    html_template = """
    <!DOCTYPE html>
    <html>
    <head>
        <style>
            .ritz .waffle {{ border-collapse: collapse; width: 100%; }}
            body {{ font-family: 'Arial', sans-serif; margin: 20px; }}
            .s0 {{ background-color: #000000; color: #ffffff; padding: 5px; font-size: 10pt; border: 1px solid #000; }}
            .s1 {{ font-size: 8pt; border: none; padding: 3px; }}
            .s2 {{ border: none; }}
            /* Severity Colors for Legend */
            .s3 {{ background-color: #ff0000; border: 1px solid #000; font-size: 10pt;}} /* Critical */
            .s4 {{ background-color: #ff6d01; border: 1px solid #000; font-size: 10pt;}} /* High */
            .s5 {{ background-color: #fcab70; border: 1px solid #000; font-size: 10pt;}} /* Medium */
            .s6 {{ background-color: #ffff00; border: 1px solid #000; font-size: 10pt;}} /* Low */
            .s7 {{ background-color: #34a853; border: 1px solid #000; font-size: 10pt;}} /* Info */

            .s8 {{ background-color: #b0b3b2; font-weight: bold; font-size: 8pt; border: 1px solid #000; padding: 3px; text-align: left; }}
            .s9 {{ background-color: #d4d4d4; font-weight: bold; font-size: 8pt; border: 1px solid #000; padding: 3px; }}
            .s11 {{ background-color: #ffffff; font-size: 8pt; border: 1px solid #000; padding: 3px; vertical-align: top; }}

            /* Dynamic row coloring */
            .critical {{ background-color: #ff0000; }}
            .high {{ background-color: #ff6d01; }}
            .medium {{ background-color: #fcab70; }}
            .low {{ background-color: #ffff00; }}

            /* Checkbox container style matched to 8pt (same size as column 1) */
            .filter-container {{
                margin-bottom: 15px;
                font-size: 8pt;
                font-weight: bold;
                display: flex;
                align-items: center;
            }}
            /* Resizes the physical checkbox box slightly to match smaller text nicely */
            .filter-container input[type="checkbox"] {{
                width: 11px;
                height: 11px;
                margin: 0 5px 0 0;
                vertical-align: middle;
            }}
        </style>
        <script>
            function toggleZeroRows() {{
                var checkbox = document.getElementById("hideZeroCheckbox");
                var rows = document.querySelectorAll(".data-row");

                rows.forEach(function(row) {{
                    var countCell = row.getElementsByClassName("instance-count")[0];
                    if (countCell) {{
                        var count = parseInt(countCell.textContent.trim(), 10);
                        if (count === 0) {{
                            if (checkbox.checked) {{
                                row.style.display = "none";
                            }} else {{
                                row.style.display = "";
                            }}
                        }}
                    }}
                }});
            }}
        </script>
    </head>
    <body onload="toggleZeroRows()">
        <div class="filter-container">
            <label style="display: flex; align-items: center;">
                <input type="checkbox" id="hideZeroCheckbox" onchange="toggleZeroRows()" checked> Hide rows with 0 instances
            </label>
        </div>

        <table class="waffle" cellspacing="0" cellpadding="0">
            <tbody>
                <tr style="height: 16px">
                    <td class="s0" colspan="5">This sheet explains how to utilize this documentation. Below are the color codes defined for the task. Below listed table give a list of sheets, along with the explanation regarding the filters used &amp; the action needed to remediate the issue. We recommend to prioritize the tasks based on their criticality.</td>
                </tr>
                <tr style="height: 16px"><td class="s1"></td><td class="s1"></td><td class="s2"></td><td class="s2"></td><td class="s2"></td></tr>

                <tr style="height: 16px"><td class="s1">Critical</td><td class="s3"></td><td class="s1"></td><td class="s1"></td><td class="s1"></td></tr>
                <tr style="height: 16px"><td class="s1">High</td><td class="s4"></td><td class="s1"></td><td class="s1"></td><td class="s1"></td></tr>
                <tr style="height: 16px"><td class="s1">Medium</td><td class="s5"></td><td class="s1"></td><td class="s1"></td><td class="s1"></td></tr>
                <tr style="height: 16px"><td class="s1">Low</td><td class="s6"></td><td class="s1"></td><td class="s1"></td><td class="s1"></td></tr>
                <tr style="height: 16px"><td class="s1">Informational</td><td class="s7"></td><td class="s1"></td><td class="s1"></td><td class="s1"></td></tr>

                <tr style="height: 16px"><td class="s1"></td><td class="s1"></td><td class="s1"></td><td class="s1"></td><td class="s1"></td></tr>

                <tr style="height: 16px">
                    <td class="s8">Sheet Name</td>
                    <td class="s8">Number of Instances</td>
                    <td class="s8">Explanation</td>
                    <td class="s8">Action Needed</td>
                    <td class="s8">Criticality</td>
                </tr>
                {rows}
            </tbody>
        </table>
    </body>
    </html>
    """

    rows_content = ""
    for cmd in data.get("command", []):
        action_str = cmd.get("actions", "")

        if "exportToExcel" in action_str:
            sheet_name = extract_filename(action_str)
            if not sheet_name:
                continue

            instances = count_instances_in_file(project_folder, sheet_name)
            explanation = cmd.get("html-merger-explanation", "")
            action_needed = cmd.get("html-merger-action-needed", "")
            severity = cmd.get("html-merger-severity", "")

            # Map severity to CSS classes
            sev_key = severity.lower()
            if sev_key in ["critical", "high", "medium", "low"]:
                sev_style = f'class="s11 {sev_key}"'
            else:
                sev_style = 'class="s11"'

            rows_content += f"""
            <tr class="data-row">
                <td class="s9">{sheet_name}</td>
                <td class="s11 instance-count">{instances}</td>
                <td class="s11">{explanation}</td>
                <td class="s11">{action_needed}</td>
                <td {sev_style}>{severity}</td>
            </tr>
            """

    os.makedirs(project_folder, exist_ok=True)
    final_path = os.path.join(project_folder, output_filename)
    with open(final_path, 'w', encoding='utf-8') as f:
        f.write(html_template.format(rows=rows_content))

    print(f"Report successfully saved to: {final_path}")

if __name__ == "__main__":
    main()