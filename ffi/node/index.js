const path = require('path');
const addonPath = path.join(__dirname, '..', '..', 'node_binding', 'node_binding.node');
const addon = require(addonPath);

const id = addon.identity();
console.log(`seed_core=${id.name}@${id.version}`);
console.log(`source_hash=${id.sourceHash ?? id.source_hash}`);
const addr = (addon.generateAddress ?? addon.generate_address)(12);
console.log(`address=${addr}`);


