import unittest

import _path  # noqa: F401
from checks import ab_004
from fixtures import TempProject, demo_app, demo_snapshots, run_check, where

API = "api/main.py"
HEAD = ("from decimal import Decimal\nfrom typing import Annotated, Optional\n"
        "from fastapi import FastAPI, Query\n"
        "from pydantic import BaseModel, ConfigDict, Field, FiniteFloat, PositiveFloat, confloat\n"
        "app = FastAPI()\n\n\n")
ROUTE = "\n\n@app.post('/spend')\ndef spend(body: Body):\n    return {}\n"


def model(field, extra=""):
    return HEAD + "class Body(BaseModel):\n%s    %s\n" % (extra, field) + ROUTE


class DemoPairTest(unittest.TestCase):
    def test_vulnerable_app(self):
        result = run_check(ab_004, demo_app("vulnerable"), demo_snapshots("vulnerable"))
        self.assertEqual(where(result), [("services/billing/app/credits.py", 24)])
        found = result["findings"][0]
        self.assertEqual(found["actually"], "Spend.amount (services/billing/app/credits.py) is a float with no limits, "
                                            "so it accepts NaN and Infinity, and POST /credits/spend takes it.")
        self.assertEqual(found["severity"], "high")
        self.assertEqual([step["kind"] for step in found["trace"]], ["entry", "flaw", "impact"])

    def test_fixed_app(self):
        self.assertEqual(run_check(ab_004, demo_app("fixed"), demo_snapshots("fixed"))["outcome"], "passed")


class FieldTest(unittest.TestCase):
    def check(self, files):
        with TempProject(files) as root:
            return run_check(ab_004, root)

    def verdict(self, source):
        result = self.check({API: source})
        if result["outcome"] == "passed":
            return None
        found = result["findings"][0]
        return found["severity"], found["actually"].split(" so it accepts ")[1].split(",")[0]

    def test_nan_accepted(self):
        for field in ("amount: float", "amount: Optional[float] = None", "amount: float | None = None",
                      "amount_cents: float", "totalPrice: float = 0.0", "amount: confloat(multiple_of=0.5)"):
            with self.subTest(field):
                self.assertEqual(self.verdict(model(field)), ("high", "NaN and Infinity"))

    def test_one_bound_lets_one_infinity_through(self):
        cases = {
            "amount: float = Field(gt=0)": "Infinity",
            "amount: PositiveFloat": "Infinity",
            "amount: Annotated[float, Field(ge=0)]": "Infinity",
            "amount: float = Field(le=500)": "-Infinity",
        }
        for field, accepted in cases.items():
            with self.subTest(field):
                self.assertEqual(self.verdict(model(field)), ("medium", accepted))

    def test_finite_fields_pass(self):
        cases = {
            "both_bounds": model("amount: float = Field(gt=0, le=500)"),
            "confloat_bounds": model("amount: confloat(gt=0, lt=100)"),
            "annotated_bounds": model("amount: Annotated[float, Field(ge=0, le=10)]"),
            "field_flag": model("amount: float = Field(allow_inf_nan=False)"),
            "model_config": model("amount: float", "    model_config = ConfigDict(allow_inf_nan=False)\n"),
            "dict_config": model("amount: float", "    model_config = {'allow_inf_nan': False}\n"),
            "class_config": model("amount: float", "    class Config:\n        allow_inf_nan = False\n\n"),
            "finite_float": model("amount: FiniteFloat"),
            "decimal": model("amount: Decimal"),
            "int": model("amount: int"),
            "not_money": model("latitude: float"),
            "lookalike_word": model("amountain: float"),
            "unused_model": model("amount: float").replace(ROUTE, "\n"),
            "tests": None,
        }
        for name, source in cases.items():
            with self.subTest(name):
                files = {"tests/test_api.py": model("amount: float")} if source is None else {API: source}
                self.assertEqual(self.check(files)["outcome"], "passed")

    def test_base_model_config_and_fields_are_followed(self):
        base = HEAD + "class Strict(BaseModel):\n    model_config = ConfigDict(allow_inf_nan=False)\n\n\n"
        strict = base + "class Body(Strict):\n    amount: float\n" + ROUTE
        self.assertEqual(self.check({API: strict})["outcome"], "passed")
        inherited = HEAD + "class Money(BaseModel):\n    amount: float\n\n\nclass Body(Money):\n    note: str\n" + ROUTE
        self.assertEqual(where(self.check({API: inherited})), [(API, 9)])

    def test_nested_models_and_other_files(self):
        item = "from pydantic import BaseModel\n\n\nclass Item(BaseModel):\n    price: float\n"
        order = (HEAD.replace("app = FastAPI()", "from .items import Item\napp = FastAPI()")
                 + "class Body(BaseModel):\n    items: list[Item]\n" + ROUTE)
        self.assertEqual(where(self.check({API: order, "api/items.py": item})), [("api/items.py", 5)])

    def test_route_parameters(self):
        route = HEAD + "@app.get('/quote')\ndef quote(amount: float%s):\n    return {}\n"
        self.assertEqual(where(self.check({API: route % ""})), [(API, 9)])
        self.assertIn("parameter amount", self.check({API: route % " = Query(1.0)"})["findings"][0]["actually"])
        self.assertEqual(self.check({API: route % " = Query(gt=0, le=100)"})["outcome"], "passed")


class ReviewTest(unittest.TestCase):
    """Cases from the stage 2e review."""

    def check(self, files):
        with TempProject(files) as root:
            return run_check(ab_004, root)

    def test_dependency_models_are_not_input(self):
        source = (HEAD.replace("from fastapi import FastAPI, Query", "from fastapi import Depends, FastAPI, Query")
                  + "class User(BaseModel):\n    credit_balance: float\n\n\n"
                  "class Spend(BaseModel):\n    amount: float = Field(gt=0, le=500)\n\n\n"
                  "@app.post('/spend')\nasync def spend(body: Spend, user: Annotated[User, Depends(get_current_user)]):\n"
                  "    return {}\n")
        self.assertEqual(self.check({API: source})["outcome"], "passed")
        as_body = source.replace("Depends(get_current_user)", "Depends()")
        self.assertEqual(self.check({API: as_body})["outcome"], "failed")

    def test_the_route_models_config_applies_to_inherited_fields(self):
        source = (HEAD + "class MoneyBase(BaseModel):\n    amount: float\n\n\n"
                  "class Body(MoneyBase):\n    model_config = ConfigDict(allow_inf_nan=False)\n" + ROUTE)
        self.assertEqual(self.check({API: source})["outcome"], "passed")

    def test_annotated_types_bounds_and_validators(self):
        annotated = model("amount: Annotated[float, Gt(0), Le(500)]").replace(
            "app = FastAPI()", "from annotated_types import Gt, Le\napp = FastAPI()")
        self.assertEqual(self.check({API: annotated})["outcome"], "passed")
        one_side = model("amount: Annotated[float, Gt(0)]").replace(
            "app = FastAPI()", "from annotated_types import Gt\napp = FastAPI()")
        self.assertEqual(self.check({API: one_side})["findings"][0]["severity"], "medium")
        validator = ("    @field_validator('amount')\n    @classmethod\n    def finite(cls, value):\n"
                     "        if not math.isfinite(value):\n            raise ValueError('amount')\n"
                     "        return value\n\n")
        checked = model("amount: float", validator).replace("app = FastAPI()", "import math\n"
                                                                               "from pydantic import field_validator\n"
                                                                               "app = FastAPI()")
        self.assertEqual(self.check({API: checked})["outcome"], "passed")
        other_field = checked.replace("@field_validator('amount')", "@field_validator('note')")
        self.assertEqual(self.check({API: other_field})["outcome"], "failed")
        cap = ("    @model_validator(mode='after')\n    def cap(self):\n        if self.amount > 500:\n"
               "            raise ValueError('amount')\n        return self\n\n")
        capped = model("amount: float = Field(gt=0)", cap).replace(
            "app = FastAPI()", "from pydantic import model_validator\napp = FastAPI()")
        self.assertEqual(self.check({API: capped})["outcome"], "passed")
        no_lower = capped.replace("Field(gt=0)", "0.0")
        self.assertEqual(self.check({API: no_lower})["findings"][0]["severity"], "high")

    def test_same_named_models_are_told_apart_by_imports(self):
        orm = "from sqlalchemy.orm import DeclarativeBase\n\n\nclass Order(DeclarativeBase):\n    id: int\n"
        schema = "from pydantic import BaseModel\n\n\nclass Order(BaseModel):\n    amount: float\n"
        route = ("from fastapi import FastAPI\nfrom . import schemas\nfrom .models import Order as OrderRow\n"
                 "app = FastAPI()\n\n\n@app.post('/orders')\ndef create(order: schemas.Order):\n    return {}\n")
        result = self.check({"app/models.py": orm, "app/schemas.py": schema, "app/main.py": route})
        self.assertEqual(where(result), [("app/schemas.py", 5)])

    def test_weak_money_words_need_company(self):
        for field in ("total_seconds: float", "data_points: float", "units_per_second: float"):
            with self.subTest(field):
                self.assertEqual(self.check({API: model(field)})["outcome"], "passed")
        for field in ("total: float", "points: float", "total_price: float"):
            with self.subTest(field):
                self.assertEqual(self.check({API: model(field)})["outcome"], "failed")


if __name__ == "__main__":
    unittest.main()
