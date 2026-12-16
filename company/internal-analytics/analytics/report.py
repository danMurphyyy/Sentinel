import pandas as pd

if __name__ == "__main__":
    sales = pd.DataFrame({"week": [1, 2, 3], "revenue": [1200, 1350, 990]})
    print(sales.describe())
