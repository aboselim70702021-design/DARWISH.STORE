#!/usr/bin/env python3
from pathlib import Path
rules = Path('firebase/firestore.rules').read_text(encoding='utf-8')
def require(condition, message):
    if not condition:
        raise SystemExit('FAIL: ' + message)
require('function isOwnProfileLinkedShop(shopId)' in rules, 'profile-linked shop read helper is missing')
helper = rules.split('function isOwnProfileLinkedShop(shopId)', 1)[1].split('\n    }', 1)[0]
require('request.auth.uid' in helper and 'users/$(request.auth.uid)' in helper, 'helper must use signed-in user profile only')
require('.data.shopId == shopId' in helper, 'helper must restrict access to exact profile shopId')
shop = rules.split('match /shops/{shopId}', 1)[1].split('match /members/{memberUid}', 1)[0]
require('allow get: if isManager(shopId) || isOwnProfileLinkedShop(shopId);' in shop, 'shop get recovery permission missing')
require('allow list: if false;' in shop, 'shop listing must remain disabled')
require('allow update: if isManager(shopId) && resource.data.ownerUid == request.auth.uid;' in shop, 'shop update guard changed')
require('allow delete: if false;' in shop, 'shop deletion must remain disabled')
member = rules.split('match /members/{memberUid}', 1)[1].split('match /devices/{deviceId}', 1)[0]
require("request.resource.data.role == 'manager'" in member, 'membership create must require manager role')
require('allow update, delete: if false;' in member, 'membership updates/deletes must remain denied')
print('PASS: Stage146 profile-linked shop ownership read is narrowly scoped; sensitive guards remain intact.')
