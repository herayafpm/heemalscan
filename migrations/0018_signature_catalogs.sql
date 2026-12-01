ALTER TABLE installed_update_packages DROP CONSTRAINT installed_update_packages_kind_check;
ALTER TABLE installed_update_packages ADD CONSTRAINT installed_update_packages_kind_check
    CHECK (kind IN ('rules','software','signatures'));
