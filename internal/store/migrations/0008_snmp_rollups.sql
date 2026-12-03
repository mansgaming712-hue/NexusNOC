ALTER TABLE snmp_devices ADD COLUMN lease_generation INTEGER NOT NULL DEFAULT 0;

CREATE TABLE snmp_hourly (
 tenant_id INTEGER NOT NULL, device_id INTEGER NOT NULL, if_index INTEGER NOT NULL,
 bucket_ms INTEGER NOT NULL, name TEXT NOT NULL, description TEXT NOT NULL,
 samples INTEGER NOT NULL, in_count INTEGER NOT NULL, out_count INTEGER NOT NULL,
 in_sum REAL NOT NULL, out_sum REAL NOT NULL, in_peak REAL, out_peak REAL,
 PRIMARY KEY(tenant_id,device_id,if_index,bucket_ms,name,description),
 FOREIGN KEY(tenant_id,device_id) REFERENCES snmp_devices(tenant_id,id) ON DELETE CASCADE
) WITHOUT ROWID;
CREATE INDEX snmp_hourly_expiry ON snmp_hourly(bucket_ms);

-- Preserve retained observations collected by earlier development builds.
INSERT INTO snmp_hourly
SELECT tenant_id,device_id,if_index,(observed_ms/3600000)*3600000 AS hour,
 coalesce(json_extract(sample,'$.name'),''),coalesce(json_extract(sample,'$.description'),''),
 count(*),count(json_extract(sample,'$.in_bps')),count(json_extract(sample,'$.out_bps')),
 total(json_extract(sample,'$.in_bps')),total(json_extract(sample,'$.out_bps')),
 max(json_extract(sample,'$.in_bps')),max(json_extract(sample,'$.out_bps'))
FROM snmp_interface_samples GROUP BY 1,2,3,4,5,6;
