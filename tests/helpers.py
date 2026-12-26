import copy


def valid_doc():
    return {
        "model": {"name": "M", "version": "1", "owner": "O", "provider": "P", "type": "LLM"},
        "intended_use": {"summary": "S", "allowed": ["a"], "out_of_scope": ["b"]},
        "data": {"sources": ["docs"], "personal_data": False,
                 "retention": "30 days", "no_training": True},
        "evals": [{"name": "e", "metric": "m", "result": "x", "threshold": "y", "status": "pass"}],
        "controls": [
            {"id": "C1", "title": "c1", "description": "d", "type": "preventive", "effectiveness": 0.5},
            {"id": "C2", "title": "c2", "description": "d", "type": "detective", "effectiveness": 0.5},
        ],
        "threats": [
            {"id": "T1", "category": "prompt_injection", "title": "t1", "description": "d",
             "likelihood": 4, "impact": 5, "controls": ["C1", "C2"]},
        ],
        "limitations": ["none known"],
    }


def mutated(fn):
    doc = copy.deepcopy(valid_doc())
    fn(doc)
    return doc
