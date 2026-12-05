import tarfile


def import_bundle(upload_path, workspace):
    with tarfile.open(upload_path) as bundle:
        bundle.extractall(workspace)
    return workspace
