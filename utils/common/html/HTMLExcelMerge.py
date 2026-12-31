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
    from lxml import etree, html
    import xlsxwriter
except:
    print("python import failure: 'lxml' or 'xlsxwriter' NOT found")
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

# optional third argument "pretty": the workbook with the look of the HTML reports (type=html-merger pretty)
pretty = len(sys.argv) > 3 and sys.argv[3] == 'pretty'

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
        # huge_tree: without it a cell over 10 MB ends the table
        page = html.document_fromstring(html_file.encode('utf-8'), parser=html.HTMLParser(encoding='utf-8', huge_tree=True))
        # code of a page is no text of a cell
        etree.strip_elements(page, 'script', 'style', with_tail=False)
        ## Extract Tables
        table = next(page.iter('table'), None)
        table_found = "Not Found"
        if table is not None and len(table):
            table_found = "Found"
        print(f"Table status: {table_found}")

        header = []
        rows = []
        for i, row in enumerate(table.iter('tr')):
            if i == 0:
                header = [el.text_content().strip().replace(LINE_MARK, '\n') for el in row.iter('th')]
            else:
                rows.append([el.text_content().strip().replace(LINE_MARK, '\n') for el in row.iter('td')])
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
row_formats = [cell_format, cell_format]
header_format = None
if pretty:
    # the look of the HTML reports (export-template.html): font Tahoma, header colours, borders, every second row
    # shaded. Cells stay aligned to the top: the lines of neighbouring cells stand side by side, and a row at Excel's
    # largest height (409 points) shows the first lines of a long cell
    look = {'text_wrap': True, 'valign': 'top', 'font_name': 'Tahoma', 'font_size': 10, 'font_color': '#222222', 'border': 1, 'border_color': '#BBBBBB'}
    row_formats = [workbook.add_format(look), workbook.add_format(dict(look, bg_color='#E8EDF3'))]
    header_format = workbook.add_format({'bold': True, 'valign': 'vcenter', 'font_name': 'Tahoma', 'font_size': 10, 'font_color': '#FFFFFF', 'bg_color': '#3A3A3A', 'border': 1, 'border_color': '#222222'})

# pretty: the width of the characters 32 to 126 in Tahoma 10, in hundredths of a pixel at 96 per inch - for each the
# wider of the font's own width and its whole-pixel width at 13 pixels per em (tahoma.ttf: hmtx, hdmx)
TAHOMA_10 = [
    417, 443, 535, 970, 728, 1302, 900, 300, 510, 510, 800, 970, 404, 500, 404, 510, 728, 728, 728,
    728, 728, 728, 728, 728, 728, 728, 500, 500, 970, 970, 970, 632, 1212, 800, 786, 801, 904, 748,
    700, 890, 900, 497, 555, 784, 663, 1027, 890, 943, 735, 943, 827, 800, 800, 874, 800, 1202, 800,
    768, 745, 510, 510, 510, 970, 728, 728, 700, 737, 615, 737, 702, 424, 737, 743, 305, 400, 664,
    305, 1120, 743, 724, 737, 737, 500, 600, 446, 743, 664, 1000, 660, 664, 600, 641, 600, 641, 970,
]

class CharacterWidths(dict):
    # any other character: as wide as the widest of the table
    def __missing__(self, character):
        return max(TAHOMA_10)

CHARACTER_WIDTHS = CharacterWidths((chr(32 + n), width) for n, width in enumerate(TAHOMA_10))

def line_pixels(text):
    return sum(map(CHARACTER_WIDTHS.__getitem__, text)) / 100.0

# pretty: the width of a column, from the widest line of each of its cells
FITTED_SHARE = 0.99     # of the cells of a column
WORTH_IT = 0.75         # of the widest line
SHORT_COLUMN = 350      # pixels: about 50 characters
MAX_COLUMN = 700        # pixels: about 100 characters

def column_pixels(header_pixels, cells):
    # As wide as its widest line, so that no line wraps. A column with a line of over 50 characters, when 99% of its
    # cells need three quarters of the widest line or less: only as wide as those need - at least half the widest
    # line -, and the lines of the few wider cells wrap: a few very long lines do not widen the column for every row.
    # Never narrower than the header, never wider than MAX_COLUMN
    if not cells:
        return header_pixels
    cells = sorted(cells)
    widest = cells[-1]
    fitted = cells[max(0, int(round(FITTED_SHARE * len(cells))) - 1)]
    width = widest
    if widest > SHORT_COLUMN and fitted <= WORTH_IT * widest:
        width = max(fitted, widest / 2.0)
    return min(max(width, header_pixels), MAX_COLUMN)

for element in elements:
    file_str = element.get("file_str")
    worksheet = workbook.add_worksheet(file_str.replace(".html", ''))
    worksheet.write_row(0, 0, element.get("header"), header_format)
    # the header: bold (up to 1.22 times as wide), with 16 pixels for its filter button
    header_pixels = [line_pixels(name) * 1.22 + 16 for name in element.get("header")]
    widest = [[] for name in element.get("header")]
    for i, row in enumerate(element.get("rows")):
        # cell by cell: write_row() stops at the first cell that is refused and leaves the rest of the row empty
        for j, value in enumerate(row):
            text = fit_cell(value, file_str)
            column = element["header"][j] if j < len(element["header"]) else str(j + 1)
            if text != value:
                print(f"WARNING: cell cut at the Excel limit: {file_str}, Excel row {i + 2}, column '{column}' ({excel_length(value)} characters)")
            if worksheet.write_string(i+1, j, text, row_formats[i % 2]) < 0:
                print(f"WARNING: cell not written: {file_str}, Excel row {i + 2}, column '{column}'")
            if pretty and text.strip() != '':
                while len(widest) <= j:
                    widest.append([])
                    header_pixels.append(0)
                # the closing line of a cut cell may wrap: it does not widen the column
                lines = text.split('\n') if text == value else text.split('\n')[:-1]
                widest[j].append(max(line_pixels(line) for line in lines))
    if pretty:
        for j, cells in enumerate(widest):
            # Excel pads a cell by 7 pixels; a column width is counted in digits of 7 pixels, after 5 pixels
            worksheet.set_column(j, j, (column_pixels(header_pixels[j], cells) + 7 - 5) / 7.0)
    worksheet.freeze_panes(1, 0)
    if element["header"]:
        worksheet.autofilter(0, 0, len(element["rows"]), len(element["header"]) - 1)
    print(f"Table written into Excel with name: {file_str}")
workbook.close()
#print(filepath+excelfilename)