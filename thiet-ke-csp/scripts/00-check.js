'use strict';
// Kiểm tra Juice Shop đang chạy trước khi thí nghiệm.
const base = (process.env.BASE_URL || 'http://localhost:3000').replace(/\/$/, '');
fetch(base + '/rest/admin/application-version')
  .then(r => r.json())
  .then(j => { console.log(`   OK: Juice Shop ${j.version} tại ${base}`); })
  .catch(() => {
    console.log(`   KHÔNG kết nối được Juice Shop tại ${base}.`);
    console.log('   Hãy chạy Juice Shop trước, ví dụ:  docker run --rm -p 3000:3000 bkimminich/juice-shop');
    process.exit(1);
  });
