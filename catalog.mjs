import {tenantFields} from "./tenant-fields.mjs";
import {documentedFields} from "./documented-fields.mjs";
export const catalog=Object.fromEntries(tenantFields.map(field=>[
 field,documentedFields[field]?{...documentedFields[field],mapping:"documented"}:{type:"unknown",values:[],mapping:"name supplied; type unconfirmed"}
]));
