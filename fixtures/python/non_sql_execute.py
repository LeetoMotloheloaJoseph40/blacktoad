# Negative case: execute() calls that are not SQL.
def deploy(executor, task):
    executor.execute(task)
    executor.execute("deploy now")
