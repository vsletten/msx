-- Contract step: drops mock_tenant.
-- msx works only on the Microsoft tenant its deployment is connected to: nothing
-- reads or writes the packaged tenant overlay this table held any more.
DROP TABLE mock_tenant;
