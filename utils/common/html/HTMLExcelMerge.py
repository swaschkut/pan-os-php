# HTML to XLS Merger script
# Designed to work with autoreporter.sh - ensure this file exists in the same directory as autoreporter.sh when run
# This script is intended to scan the output directories of autoreporter.sh and combine the HTML files into a single Excel workbook
# with multiple tabs for ease of reading.

try:
    import os, re
except ImportError:
    print("python import failure: 'os, re' NOT found")
    exit()

try:
    import pandas as pd
except ImportError:
    print("python import failure: 'pandas' NOT found")
    exit()

try:
    from bs4 import BeautifulSoup
    import xlsxwriter
except:
    print("python import failure: 'bs4' NOT found")
    exit()

try:
    import sys
except ImportError:
    print("python import failure: 'sys' NOT found")
    exit()

try:
    from io import StringIO
except ImportError:
    print("python import failure: 'StringIO' from io NOT found")
    exit()

def sorted_directory_listing_with_os_scandir(directory):
    with os.scandir(directory) as entries:
        sorted_entries = sorted(entries, key=lambda entry: entry.name)
        sorted_items = [entry.name for entry in sorted_entries]
    return sorted_items

filepath = sys.argv[1]
if filepath.endswith('/'):
    filepath = filepath
else:
    filepath = sys.argv[1]+'/'

excelfilename = sys.argv[2]

cwd = os.path.dirname(filepath)

#cwd = "./"

#print("Found directory "+cwd)

elements = []
# a line break of a cell while the page is parsed (private use character)
LINE_MARK = '\ue000'

for file_str in sorted_directory_listing_with_os_scandir(cwd):
    if file_str.endswith('.html'):
        if file_str.endswith('index_assessment.html'):
            continue

        print("Found HTML file "+file_str+" in directory "+cwd)
        srcFile = cwd+"/"+file_str
        # Read HTML Files
        print(srcFile)
        html_file = None
        with open(srcFile, 'r') as src:
            html_file = src.read()
            print(f"File read complete for file: {srcFile}")
        # each line of a cell stays a line of the Excel cell (replaced before parsing: far fewer elements)
        # The mark is no white space: an empty first / last line stays, so the lines of two columns stay side by side
        html_file = re.sub(r'<br\b[^>]*>(\r?\n)?', LINE_MARK, html_file, flags=re.IGNORECASE)
        ##bs4 for html parsing
        soup = BeautifulSoup(html_file, features='lxml')
        ## Extract Tables
        table = soup.find('table')
        table_found = "Not Found"
        if table and len(table):
            table_found = "Found"
        print(f"Table status: {table_found}")

        header = []
        rows = []
        for i, row in enumerate(table.find_all('tr')):
            if i == 0:
                header = [el.text.strip().replace(LINE_MARK, '\n') for el in row.find_all('th')]
            else:
                rows.append([el.text.strip().replace(LINE_MARK, '\n') for el in row.find_all('td')])
        cache = {}
        cache["header"] = header
        cache["rows"] = rows
        cache["file_str"] = file_str
        elements.append(cache)

# the longest text an Excel cell can hold
CELL_LIMIT = 32767

def excel_length(text):
    # Excel counts UTF-16 units
    return len(text.encode('utf-16-le', 'surrogatepass')) // 2

def fit_cell(text, file_str):
    # cut at a line, with a last line that says so
    length = excel_length(text)
    if length <= CELL_LIMIT:
        return text
    mark = f"[cut at the Excel limit of {CELL_LIMIT} characters, the whole cell has {length}: see {file_str}]"
    room = CELL_LIMIT - len(mark) - 1
    kept = text[:room]
    while excel_length(kept) > room:
        kept = kept[:-1]
    end = kept.rfind('\n')
    if end > 0 and text[len(kept)] != '\n':
        kept = kept[:end]
    return kept + '\n' + mark

# text stays text: no link (a URL over 2079 characters is refused, several URLs of a cell became one link), no formula
workbook = xlsxwriter.Workbook(filepath+excelfilename, {'strings_to_urls': False, 'strings_to_formulas': False, 'strings_to_numbers': False})
cell_format = workbook.add_format({'text_wrap': True, 'valign': 'top'})
for element in elements:
    file_str = element.get("file_str")
    worksheet = workbook.add_worksheet(file_str.replace(".html", ''))
    worksheet.write_row(0, 0, element.get("header"))
    for i, row in enumerate(element.get("rows")):
        # cell by cell: write_row() stops at the first cell that is refused and leaves the rest of the row empty
        for j, value in enumerate(row):
            text = fit_cell(value, file_str)
            column = element["header"][j] if j < len(element["header"]) else str(j + 1)
            if text != value:
                print(f"WARNING: cell cut at the Excel limit: {file_str}, Excel row {i + 2}, column '{column}' ({excel_length(value)} characters)")
            if worksheet.write_string(i+1, j, text, cell_format) < 0:
                print(f"WARNING: cell not written: {file_str}, Excel row {i + 2}, column '{column}'")
    worksheet.freeze_panes(1, 0)
    if element["header"]:
        worksheet.autofilter(0, 0, len(element["rows"]), len(element["header"]) - 1)
    print(f"Table written into Excel with name: {file_str}")
workbook.close()
#print(filepath+excelfilename)