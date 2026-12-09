
from semantic_version import Version


def is_version_affected(installed_version, events):
    """
    Check whether an installed npm version is within
    an OSV SEMVER affected range.

    Returns:
        True  = affected
        False = not affected
        None  = unable to evaluate
    """

    try:
        installed = Version(installed_version)
    except (ValueError, TypeError):
        return None

    range_active = False
    range_start = None

    for event in events:

        if "introduced" in event:

            value = event["introduced"]

            if value == "0":
                range_start = None
            else:
                try:
                    range_start = Version(value)
                except (ValueError, TypeError):
                    return None

            range_active = True

        elif "fixed" in event or "limit" in event:

            value = event.get("fixed", event.get("limit"))

            try:
                range_end = Version(value)
            except (ValueError, TypeError):
                return None

            if range_active:
                if (
                    (range_start is None or installed >= range_start)
                    and installed < range_end
                ):
                    return True

            range_active = False
            range_start = None

        elif "last_affected" in event:

            try:
                range_end = Version(event["last_affected"])
            except (ValueError, TypeError):
                return None

            if range_active:
                if (
                    (range_start is None or installed >= range_start)
                    and installed <= range_end
                ):
                    return True

            range_active = False
            range_start = None

        else:
            return None

    # An open-ended affected range continues indefinitely.
    if range_active:
        return (
            range_start is None
            or installed >= range_start
        )

    return False
